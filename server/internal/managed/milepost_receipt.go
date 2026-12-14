package managed

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"time"
)

// milepostReceipt is all that survives an attempt retired because its media
// had already ended: that media's final stop result, scoped to the exact
// portal operation, until a fixed cutoff. It grants nothing and cannot start,
// extend or restore media.
type milepostReceipt struct {
	result    <-chan bool
	until     time.Time
	attempt   [milepostAttemptBytes]byte
	assigned  bool
	actor     StaffID
	role      Role
	authority [sha256.Size]byte
	expiresAt int64
}

// retireEndedMedia revokes exactly like stop after the transport reported that
// the attempt's media is no longer live. Only while the request and the
// original deadlines are still current does it keep that media's receipt, for
// one exact portal Stop, until the earlier of cutoff and milepostStopWait.
func (h *milepostHandler) retireEndedMedia(ctx context.Context, online *milepostRegistration, cutoff time.Time) {
	retired := online.attempt
	h.stop(online)
	now := h.now()
	if retired.mediaID == "" || retired.stopReceipt == nil || ctx.Err() != nil || !now.Before(cutoff) {
		return
	}
	receipt := milepostReceipt{
		result: retired.stopReceipt, until: earlier(cutoff, now.Add(milepostStopWait)),
		attempt: retired.id, actor: retired.actor, role: retired.role,
	}
	if assignment := retired.assignment; assignment != nil {
		receipt.assigned, receipt.authority, receipt.expiresAt = true, assignment.authority, assignment.expiresAt.Unix()
	}
	online.receipt = receipt
}

// claimStopReceipt hands the kept receipt, once, to an unexpired Stop that
// exactly matches the retired operation after its attempt is gone. Any other
// request sees the ordinary unavailable response and leaves the receipt alone.
func (h *milepostHandler) claimStopReceipt(online *milepostRegistration, request milepostRequest) (milepostResponse, <-chan bool) {
	saved := online.receipt
	if saved.result != nil && !h.now().Before(saved.until) {
		online.receipt, saved = milepostReceipt{}, milepostReceipt{}
	}
	if saved.result == nil || online.attempt.id != ([milepostAttemptBytes]byte{}) || !saved.matches(request) {
		return milepostResponse{State: "unavailable"}, nil
	}
	online.receipt = milepostReceipt{}
	return milepostResponse{State: "stop_unconfirmed"}, saved.result
}

func (r milepostReceipt) matches(request milepostRequest) bool {
	if r.attempt != request.attempt {
		return false
	}
	if r.assigned {
		return request.op == "wfh_stop" && r.expiresAt == request.expiresAt &&
			subtle.ConstantTimeCompare(r.authority[:], request.authority[:]) == 1
	}
	return request.op == "stop" && r.actor == request.actor && r.role == request.role
}
