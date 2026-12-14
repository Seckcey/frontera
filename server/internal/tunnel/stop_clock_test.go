package tunnel

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func invalidClockCases() []func(time.Time) time.Time {
	return []func(time.Time) time.Time{
		func(time.Time) time.Time { return time.Time{} },
		func(time.Time) time.Time { return time.Unix(0, 0).UTC() },
		func(time.Time) time.Time { return time.Unix(-10, 0).UTC() },
		func(base time.Time) time.Time { return base.Add(-time.Millisecond) },
		func(base time.Time) time.Time { return base.Add(-24 * time.Hour) },
		func(time.Time) time.Time { return time.UnixMilli(maxJSSafeInt + 1).UTC() },
	}
}

func prepareSignedRenewal(t *testing.T, sess *Session, role Role, ep testEndpoint, seq uint64, now time.Time) []byte {
	t.Helper()
	nonce, err := sess.IssueChallenge(role, now)
	if err != nil {
		t.Fatalf("IssueChallenge(%s): %v", role, err)
	}
	digest, err := sess.ManifestDigestString()
	if err != nil {
		t.Fatalf("ManifestDigestString: %v", err)
	}
	signedReq, err := SignPayload(ep.signPriv, LeaseChallenge{
		Type:   TypeChallenge,
		Digest: digest,
		Role:   role,
		Seq:    seq,
		Nonce:  nonce,
	})
	if err != nil {
		t.Fatalf("SignPayload renewal(%s): %v", role, err)
	}
	return signedReq
}

func assertRevokedNoRevival(t *testing.T, sess *Session, preSignedViewer, preSignedHost []byte, validNow time.Time) {
	t.Helper()
	if sess.CanForward(validNow) {
		t.Fatalf("CanForward must be false immediately after revocation")
	}
	st := sess.Status(validNow)
	if st.ForwardingAllowed || st.ViewerLeaseLive || st.HostLeaseLive {
		t.Fatalf("expected non-forwarding revoked status, got %+v", st)
	}
	if st.State != StateStopping && st.State != StateStopped && st.State != StateExpired {
		t.Fatalf("expected stopping or terminal state after revocation, got %+v", st)
	}
	if _, err := sess.IssueLease(RoleViewer, preSignedViewer, validNow); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("pre-signed viewer IssueLease must fail with ErrSessionEnded, got %v", err)
	}
	if _, err := sess.IssueLease(RoleHost, preSignedHost, validNow); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("pre-signed host IssueLease must fail with ErrSessionEnded, got %v", err)
	}
	if _, err := sess.IssueChallenge(RoleViewer, validNow); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("viewer IssueChallenge must fail with ErrSessionEnded, got %v", err)
	}
	if _, err := sess.IssueChallenge(RoleHost, validNow); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("host IssueChallenge must fail with ErrSessionEnded, got %v", err)
	}
	if err := sess.RefreshProgress(validNow); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("RefreshProgress must fail with ErrSessionEnded, got %v", err)
	}
	if sess.CanForward(validNow) {
		t.Fatalf("session must remain non-forwarding after rejected renewal attempts")
	}
}

func TestStopZeroAndInvalidTimeRevokesWithoutRevival(t *testing.T) {
	for idx, makeBad := range invalidClockCases() {
		auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)

		tLive := clk.Set(now.Add(200 * time.Millisecond))
		if !sess.CanForward(tLive) {
			t.Fatalf("case %d: expected active forwarding before Stop", idx)
		}
		preV := prepareSignedRenewal(t, sess, RoleViewer, viewer, 2, tLive)
		preH := prepareSignedRenewal(t, sess, RoleHost, host, 2, tLive)

		badNow := makeBad(now)
		// Observation-only Status/CanForward with invalid time must deny without revoking.
		if sess.CanForward(badNow) {
			t.Fatalf("case %d: CanForward(invalid) must be false", idx)
		}
		if stObs := sess.Status(badNow); stObs.ForwardingAllowed || stObs.ViewerLeaseLive || stObs.HostLeaseLive || stObs.State != StateActive {
			t.Fatalf("case %d: Status(invalid) must remain observation-only on active session, got %+v", idx, stObs)
		}
		if !sess.CanForward(tLive) {
			t.Fatalf("case %d: Status(invalid) must not revoke active session", idx)
		}

		tStop := clk.Set(now.Add(500 * time.Millisecond))
		stopWire, err := sess.Stop(badNow)
		if err != nil {
			t.Fatalf("case %d: Stop(%v) returned unexpected error: %v", idx, badNow, err)
		}
		stopBody, err := VerifySigned(auth.PublicKey(), stopWire)
		if err != nil {
			t.Fatalf("case %d: VerifySigned stop notice: %v", idx, err)
		}
		var sn StopNotice
		if err := json.Unmarshal(stopBody, &sn); err != nil {
			t.Fatalf("case %d: Unmarshal stop notice: %v", idx, err)
		}
		wantDeadlineMs := tStop.Add(StopConfirmBudget).UnixMilli()
		if sn.Type != TypeStop || sn.DeadlineMs != wantDeadlineMs {
			t.Fatalf("case %d: expected stop notice deadline %d, got %+v", idx, wantDeadlineMs, sn)
		}

		tCheck := clk.Set(tStop.Add(50 * time.Millisecond))
		assertRevokedNoRevival(t, sess, preV, preH, tCheck)

		stopAgain, err := sess.Stop(badNow)
		if err != nil || !bytes.Equal(stopWire, stopAgain) {
			t.Fatalf("case %d: idempotent Stop(invalid) must return identical notice", idx)
		}

		// Receipt authentication and 3s confirmation window remain unchanged.
		badViewerReceipt, err := SignPayload(viewer.signPriv, StopConfirmation{
			Type:      TypeStopped,
			Digest:    sn.Digest,
			Challenge: sn.Challenge,
		})
		if err != nil {
			t.Fatalf("case %d: SignPayload viewer receipt: %v", idx, err)
		}
		if _, err := sess.ConfirmStop(badViewerReceipt, tCheck); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("case %d: viewer receipt must fail with ErrInvalidSignature, got %v", idx, err)
		}

		hostReceipt, err := SignPayload(host.signPriv, StopConfirmation{
			Type:      TypeStopped,
			Digest:    sn.Digest,
			Challenge: sn.Challenge,
		})
		if err != nil {
			t.Fatalf("case %d: SignPayload host receipt: %v", idx, err)
		}
		if idx%2 == 0 {
			tConfirm := clk.Set(tStop.Add(time.Second))
			if _, err := sess.ConfirmStop(hostReceipt, tConfirm); err != nil {
				t.Fatalf("case %d: timely host ConfirmStop failed: %v", idx, err)
			}
			if confirmed := <-sess.Result(); !confirmed {
				t.Fatalf("case %d: expected confirmed Result() true", idx)
			}
			if st := sess.Status(tConfirm); st.State != StateStopped || !st.StopConfirmed || st.Reason != ReasonStopConfirmed {
				t.Fatalf("case %d: expected confirmed stopped status, got %+v", idx, st)
			}
		} else {
			tLate := clk.Set(tStop.Add(StopConfirmBudget))
			if _, err := sess.ConfirmStop(hostReceipt, tLate); !errors.Is(err, ErrSessionNotStopping) {
				t.Fatalf("case %d: late ConfirmStop at deadline must fail, got %v", idx, err)
			}
			if confirmed := <-sess.Result(); confirmed {
				t.Fatalf("case %d: expected unconfirmed Result() false after window", idx)
			}
			if st := sess.Status(tLate); st.State != StateStopped || st.StopConfirmed || st.Reason != ReasonStopUnconfirmed {
				t.Fatalf("case %d: expected unconfirmed stopped status, got %+v", idx, st)
			}
		}
	}
}

func TestDisconnectZeroAndInvalidTimeRevokesWithoutRevival(t *testing.T) {
	t.Run("ActiveLanesAndUnknownRoleLane", func(t *testing.T) {
		lanes := []struct {
			role Role
			lane Lane
		}{
			{RoleViewer, LaneControl},
			{RoleViewer, LaneMedia},
			{RoleHost, LaneMedia},
			{RoleHost, LaneControl},
		}

		for _, lc := range lanes {
			for idx, makeBad := range invalidClockCases() {
				auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
				acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
				acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)

				tLive := clk.Set(now.Add(250 * time.Millisecond))
				if !sess.CanForward(tLive) {
					t.Fatalf("role=%s lane=%s case=%d: expected active forwarding", lc.role, lc.lane, idx)
				}

				badNow := makeBad(now)
				// Unrelated unknown role/lane must be ignored even with zero/invalid time.
				sess.Disconnect(Role("unknown"), lc.lane, badNow)
				sess.Disconnect(lc.role, Lane("unknown"), badNow)
				if !sess.CanForward(tLive) {
					t.Fatalf("role=%s lane=%s case=%d: unknown role/lane must not revoke forwarding", lc.role, lc.lane, idx)
				}

				preV := prepareSignedRenewal(t, sess, RoleViewer, viewer, 2, tLive)
				preH := prepareSignedRenewal(t, sess, RoleHost, host, 2, tLive)

				tDrop := clk.Set(now.Add(600 * time.Millisecond))
				sess.Disconnect(lc.role, lc.lane, badNow)

				tCheck := clk.Set(tDrop.Add(50 * time.Millisecond))
				assertRevokedNoRevival(t, sess, preV, preH, tCheck)

				if lc.role == RoleHost && lc.lane == LaneControl {
					st := sess.Status(tCheck)
					if st.State != StateStopped || st.StopConfirmed || st.Reason != ReasonStopUnconfirmed || st.HostControlReady {
						t.Fatalf("host control drop case=%d: expected immediate unconfirmed stop, got %+v", idx, st)
					}
					if confirmed := <-sess.Result(); confirmed {
						t.Fatalf("host control drop case=%d: expected Result() false", idx)
					}
				} else {
					stopWire, ok := sess.StopNotification()
					if !ok {
						t.Fatalf("role=%s lane=%s case=%d: expected signed StopNotice", lc.role, lc.lane, idx)
					}
					stopBody, err := VerifySigned(auth.PublicKey(), stopWire)
					if err != nil {
						t.Fatalf("role=%s lane=%s case=%d: VerifySigned stop: %v", lc.role, lc.lane, idx, err)
					}
					var sn StopNotice
					if err := json.Unmarshal(stopBody, &sn); err != nil {
						t.Fatalf("role=%s lane=%s case=%d: Unmarshal stop: %v", lc.role, lc.lane, idx, err)
					}
					if sn.DeadlineMs != tDrop.Add(StopConfirmBudget).UnixMilli() {
						t.Fatalf("role=%s lane=%s case=%d: unexpected deadline %d", lc.role, lc.lane, idx, sn.DeadlineMs)
					}

					if idx == 0 {
						// Zero-time loss of host control during StateStopping immediately finalizes unconfirmed.
						sess.Disconnect(RoleHost, LaneControl, time.Time{})
						tAfterHC := clk.Set(tCheck.Add(50 * time.Millisecond))
						if st := sess.Status(tAfterHC); st.State != StateStopped || st.StopConfirmed || st.Reason != ReasonStopUnconfirmed {
							t.Fatalf("role=%s lane=%s: expected unconfirmed stop after zero-time host control drop, got %+v", lc.role, lc.lane, st)
						}
						if confirmed := <-sess.Result(); confirmed {
							t.Fatalf("role=%s lane=%s: expected Result() false", lc.role, lc.lane)
						}
					} else {
						hostReceipt, err := SignPayload(host.signPriv, StopConfirmation{
							Type:      TypeStopped,
							Digest:    sn.Digest,
							Challenge: sn.Challenge,
						})
						if err != nil {
							t.Fatalf("SignPayload host receipt: %v", err)
						}
						tConfirm := clk.Set(tDrop.Add(time.Second))
						if _, err := sess.ConfirmStop(hostReceipt, tConfirm); err != nil {
							t.Fatalf("role=%s lane=%s case=%d: ConfirmStop failed: %v", lc.role, lc.lane, idx, err)
						}
						if confirmed := <-sess.Result(); !confirmed {
							t.Fatalf("role=%s lane=%s case=%d: expected Result() true", lc.role, lc.lane, idx)
						}
					}
				}
			}
		}
	})

	t.Run("JoiningUnadmittedIgnoredAndAdmittedRevokedOnZeroTime", func(t *testing.T) {
		now := testBaseTime()
		auth, _ := newTestAuthority(t, now)
		sess, err := auth.NewSession(validConfig(now), now)
		if err != nil {
			t.Fatalf("NewSession: %v", err)
		}
		v := newTestEndpoint(t, 0x11)
		h := newTestEndpoint(t, 0x22)
		vt, err := sess.Register(RoleViewer, v.kxPub[:], v.signPub, now)
		if err != nil {
			t.Fatalf("Register viewer: %v", err)
		}
		if _, err := sess.Register(RoleHost, h.kxPub[:], h.signPub, now); err != nil {
			t.Fatalf("Register host: %v", err)
		}
		if err := sess.Admit(RoleViewer, LaneControl, vt.Control, now); err != nil {
			t.Fatalf("Admit viewer control: %v", err)
		}

		// Unadmitted lane and unknown role/lane with zero time must not drop the joining session.
		sess.Disconnect(RoleViewer, LaneMedia, time.Time{})
		sess.Disconnect(Role("unknown"), LaneControl, time.Time{})
		if st := sess.Status(now); st.State != StateJoining || !st.ViewerControlReady {
			t.Fatalf("unadmitted/unknown zero-time Disconnect altered joining session: %+v", st)
		}

		// Admitted lane drop with zero time must expire with ReasonLaneDropped and revoke unused tickets.
		sess.Disconnect(RoleViewer, LaneControl, time.Time{})
		st := sess.Status(now)
		if st.State != StateExpired || st.Reason != ReasonLaneDropped || st.ViewerControlReady {
			t.Fatalf("expected lane_dropped expiration on admitted lane loss, got %+v", st)
		}
		if err := sess.Admit(RoleViewer, LaneMedia, vt.Media, now); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("expected unused tickets revoked after lane drop, got %v", err)
		}
		if confirmed := <-sess.Result(); confirmed {
			t.Fatalf("expected Result() false on lane_dropped")
		}
	})
}

func TestInvalidTimeFallbackHonorsObservedClockEarlierExpiryAndTerminalStatus(t *testing.T) {
	t.Run("UsesLastObservedTimeWhenDeterministicClockUnchanged", func(t *testing.T) {
		// 1. Stop(time.Time{}) uses last observed time when synthetic clock remains at base.
		auth1, _, sess1, viewer1, host1, now1 := setupActiveSessionWithClock(t)
		acquireLeaseHelper(t, auth1.PublicKey(), sess1, RoleViewer, viewer1, 1, now1)
		acquireLeaseHelper(t, auth1.PublicKey(), sess1, RoleHost, host1, 1, now1)

		tObs1 := now1.Add(2 * time.Second)
		if err := sess1.RefreshProgress(tObs1); err != nil {
			t.Fatalf("RefreshProgress: %v", err)
		}
		stopWire1, err := sess1.Stop(time.Time{})
		if err != nil {
			t.Fatalf("Stop(zero): %v", err)
		}
		stopBody1, err := VerifySigned(auth1.PublicKey(), stopWire1)
		if err != nil {
			t.Fatalf("VerifySigned: %v", err)
		}
		var sn1 StopNotice
		if err := json.Unmarshal(stopBody1, &sn1); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if sn1.DeadlineMs != tObs1.Add(StopConfirmBudget).UnixMilli() {
			t.Fatalf("expected Stop(zero) deadline anchored at last observed time %d, got %d", tObs1.Add(StopConfirmBudget).UnixMilli(), sn1.DeadlineMs)
		}
		if sess1.CanForward(tObs1) {
			t.Fatalf("expected CanForward false after Stop(zero)")
		}

		// 2. Disconnect(..., time.Time{}) likewise uses last observed time.
		auth2, _, sess2, viewer2, host2, now2 := setupActiveSessionWithClock(t)
		acquireLeaseHelper(t, auth2.PublicKey(), sess2, RoleViewer, viewer2, 1, now2)
		acquireLeaseHelper(t, auth2.PublicKey(), sess2, RoleHost, host2, 1, now2)

		tObs2 := now2.Add(1800 * time.Millisecond)
		if err := sess2.RefreshProgress(tObs2); err != nil {
			t.Fatalf("RefreshProgress: %v", err)
		}
		sess2.Disconnect(RoleViewer, LaneMedia, time.Time{})
		stopWire2, ok := sess2.StopNotification()
		if !ok {
			t.Fatalf("expected StopNotification after media Disconnect(zero)")
		}
		stopBody2, err := VerifySigned(auth2.PublicKey(), stopWire2)
		if err != nil {
			t.Fatalf("VerifySigned: %v", err)
		}
		var sn2 StopNotice
		if err := json.Unmarshal(stopBody2, &sn2); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if sn2.DeadlineMs != tObs2.Add(StopConfirmBudget).UnixMilli() {
			t.Fatalf("expected Disconnect(zero) deadline anchored at last observed time %d, got %d", tObs2.Add(StopConfirmBudget).UnixMilli(), sn2.DeadlineMs)
		}
		if sess2.CanForward(tObs2) {
			t.Fatalf("expected CanForward false after Disconnect(zero)")
		}
	})

	t.Run("HonorsEarlierExpirationAndTerminalConfirmedStatus", func(t *testing.T) {
		// Earlier lease expiry honored on Stop(zero) and Disconnect(zero).
		for _, useDisconnect := range []bool{false, true} {
			auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
			acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
			acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)

			tPastLease := clk.Set(now.Add(MaxLeaseTTL + 200*time.Millisecond))
			if useDisconnect {
				sess.Disconnect(RoleViewer, LaneMedia, time.Time{})
			} else {
				endedWire, err := sess.Stop(time.Time{})
				if err != nil || len(endedWire) == 0 {
					t.Fatalf("Stop(zero) after lease expiry failed: wire=%d err=%v", len(endedWire), err)
				}
			}

			st := sess.Status(tPastLease)
			if st.State != StateExpired || st.Reason != ReasonLeaseExpired || st.StopConfirmed {
				t.Fatalf("useDisconnect=%v: expected earlier lease_expired honored, got %+v", useDisconnect, st)
			}
			endedWire, ok := sess.EndedNotification(tPastLease)
			if !ok {
				t.Fatalf("useDisconnect=%v: expected ended notification", useDisconnect)
			}
			endedBody, err := VerifySigned(auth.PublicKey(), endedWire)
			if err != nil {
				t.Fatalf("VerifySigned ended: %v", err)
			}
			var en EndedNotice
			if err := json.Unmarshal(endedBody, &en); err != nil {
				t.Fatalf("Unmarshal ended: %v", err)
			}
			if en.Reason != ReasonLeaseExpired || en.Confirmed || en.EndedMs != now.Add(MaxLeaseTTL).UnixMilli() {
				t.Fatalf("useDisconnect=%v: unexpected ended notice %+v", useDisconnect, en)
			}
		}

		// Terminal confirmed status preserved across subsequent Stop(invalid) and Disconnect(invalid).
		auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)

		tStop := clk.Set(now.Add(time.Second))
		stopWire, err := sess.Stop(tStop)
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
		stopBody, _ := VerifySigned(auth.PublicKey(), stopWire)
		var sn StopNotice
		_ = json.Unmarshal(stopBody, &sn)
		receipt, err := SignPayload(host.signPriv, StopConfirmation{
			Type:      TypeStopped,
			Digest:    sn.Digest,
			Challenge: sn.Challenge,
		})
		if err != nil {
			t.Fatalf("SignPayload: %v", err)
		}
		tConfirm := clk.Set(tStop.Add(500 * time.Millisecond))
		ended1, err := sess.ConfirmStop(receipt, tConfirm)
		if err != nil {
			t.Fatalf("ConfirmStop: %v", err)
		}

		ended2, err := sess.Stop(time.Time{})
		if err != nil || !bytes.Equal(ended1, ended2) {
			t.Fatalf("Stop(zero) after confirmed stop must preserve ended notice")
		}
		sess.Disconnect(RoleHost, LaneControl, time.Unix(-5, 0).UTC())
		st := sess.Status(clk.Set(tConfirm.Add(100 * time.Millisecond)))
		if st.State != StateStopped || !st.StopConfirmed || st.Reason != ReasonStopConfirmed {
			t.Fatalf("terminal confirmed stop altered by invalid-time calls: %+v", st)
		}
	})
}
