package tunnel

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

func setupManagedActiveSession(t *testing.T, grantTTL, hardTTL time.Duration) (*Authority, *testClock, *Session, testEndpoint, testEndpoint, time.Time) {
	t.Helper()
	now := testBaseTime()
	auth, clk := newTestAuthority(t, now)
	cfg := validConfig(now)
	cfg.HardExpiry = now.Add(hardTTL)
	cfg.GrantExpiry = now.Add(grantTTL)
	sess, err := auth.NewSession(cfg, now)
	if err != nil {
		t.Fatalf("NewSession managed: %v", err)
	}
	viewer := newTestEndpoint(t, 0x10)
	host := newTestEndpoint(t, 0x20)

	vt, err := sess.Register(RoleViewer, viewer.kxPub[:], viewer.signPub, now)
	if err != nil {
		t.Fatalf("Register viewer: %v", err)
	}
	viewer.tickets = vt

	ht, err := sess.Register(RoleHost, host.kxPub[:], host.signPub, now)
	if err != nil {
		t.Fatalf("Register host: %v", err)
	}
	host.tickets = ht

	if err := sess.Admit(RoleViewer, LaneControl, vt.Control, now); err != nil {
		t.Fatalf("Admit viewer control: %v", err)
	}
	if err := sess.Admit(RoleViewer, LaneMedia, vt.Media, now); err != nil {
		t.Fatalf("Admit viewer media: %v", err)
	}
	if err := sess.Admit(RoleHost, LaneControl, ht.Control, now); err != nil {
		t.Fatalf("Admit host control: %v", err)
	}
	if err := sess.Admit(RoleHost, LaneMedia, ht.Media, now); err != nil {
		t.Fatalf("Admit host media: %v", err)
	}
	return auth, clk, sess, viewer, host, now
}

func assertSignedEndedNotice(t *testing.T, authPub ed25519.PublicKey, sess *Session, now time.Time, wantReason string, wantConfirmed bool, wantEndedMs int64) {
	t.Helper()
	wire, ok := sess.EndedNotification(now)
	if !ok {
		t.Fatalf("expected EndedNotification at %v", now)
	}
	body, err := VerifySigned(authPub, wire)
	if err != nil {
		t.Fatalf("VerifySigned ended: %v", err)
	}
	var en EndedNotice
	if err := json.Unmarshal(body, &en); err != nil {
		t.Fatalf("Unmarshal ended: %v", err)
	}
	digest, err := sess.ManifestDigestString()
	if err != nil {
		t.Fatalf("ManifestDigestString: %v", err)
	}
	if en.Type != TypeEnded || en.Digest != digest || en.Reason != wantReason || en.Confirmed != wantConfirmed || en.EndedMs != wantEndedMs {
		t.Fatalf("unexpected ended notice: got %+v, want reason=%q confirmed=%v endedMs=%d", en, wantReason, wantConfirmed, wantEndedMs)
	}
}

func TestGrantStandaloneSessionAndScopeValidation(t *testing.T) {
	t.Run("StandaloneZeroGrantPreservesBehaviorAndRefusesExtendGrant", func(t *testing.T) {
		auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
		vLease := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
		hLease := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)
		if vLease.TTLMs != MaxLeaseTTLMs || hLease.TTLMs != MaxLeaseTTLMs {
			t.Fatalf("expected standalone full %dms leases, got viewer=%d host=%d", MaxLeaseTTLMs, vLease.TTLMs, hLease.TTLMs)
		}

		tLive := clk.Set(now.Add(500 * time.Millisecond))
		if err := sess.ExtendGrant(now.Add(5*time.Minute), tLive); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("standalone ExtendGrant expected ErrInvalidScope, got %v", err)
		}
		if err := sess.ExtendGrant(now.Add(5*time.Minute), time.Time{}); !errors.Is(err, ErrInvalidTime) {
			t.Fatalf("standalone ExtendGrant(zero now) expected ErrInvalidTime, got %v", err)
		}
		if !sess.CanForward(tLive) {
			t.Fatalf("failed ExtendGrant on standalone session must not disrupt forwarding")
		}

		// Calling ExtendGrant with later valid now still advances deadlines under lock before refusing.
		tPastLease := now.Add(MaxLeaseTTL)
		if err := sess.ExtendGrant(now.Add(5*time.Minute), tPastLease); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("standalone ExtendGrant at expiry expected ErrInvalidScope, got %v", err)
		}
		if st := sess.Status(tLive); st.State != StateExpired || st.Reason != ReasonLeaseExpired {
			t.Fatalf("expected standalone ExtendGrant to advance deadlines under lock, got %+v", st)
		}
	})

	t.Run("NewSessionGrantValidationFlooringAndHardExpiryTie", func(t *testing.T) {
		now := testBaseTime()
		auth, clk := newTestAuthority(t, now)

		badGrants := []time.Time{
			time.Unix(0, 0).UTC(),
			time.Unix(0, 500_000).UTC(),
			time.Unix(-10, 0).UTC(),
			time.UnixMilli(maxJSSafeInt + 1).UTC(),
			now.Add(-time.Millisecond),
			now,
			now.Add(999 * time.Microsecond), // floors to now.UnixMilli(), must fail conservatively
			now.Add(15*time.Minute + 100*time.Microsecond),
			now.Add(15*time.Minute + time.Millisecond),
		}
		for i, bad := range badGrants {
			cfg := validConfig(now)
			cfg.GrantExpiry = bad
			if _, err := auth.NewSession(cfg, now); !errors.Is(err, ErrInvalidScope) {
				t.Fatalf("badGrants[%d]=%v expected ErrInvalidScope, got %v", i, bad, err)
			}
		}

		// Sub-millisecond caller now (600us) with grant in same millisecond (950us) floors to <= effCreate -> rejected.
		subNow := now.Add(600 * time.Microsecond)
		cfgSameMs := validConfig(subNow)
		cfgSameMs.GrantExpiry = now.Add(950 * time.Microsecond)
		if _, err := auth.NewSession(cfgSameMs, subNow); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("same-millisecond sub-ms GrantExpiry expected ErrInvalidScope, got %v", err)
		}

		// Must be strictly future against BOTH trusted clock and caller timestamp.
		clk.Set(now.Add(2 * time.Second))
		cfgBehindTrusted := validConfig(now)
		cfgBehindTrusted.HardExpiry = now.Add(15 * time.Minute)
		cfgBehindTrusted.GrantExpiry = now.Add(1500 * time.Millisecond) // > caller (now), < trusted (now+2s)
		if _, err := auth.NewSession(cfgBehindTrusted, now); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("GrantExpiry <= trusted clock expected ErrInvalidScope, got %v", err)
		}

		clk.Set(now)
		aheadCaller := now.Add(2 * time.Second)
		cfgBehindCaller := validConfig(aheadCaller)
		cfgBehindCaller.GrantExpiry = now.Add(1500 * time.Millisecond) // > trusted (now), < caller (now+2s)
		if _, err := auth.NewSession(cfgBehindCaller, aheadCaller); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("GrantExpiry <= caller time expected ErrInvalidScope, got %v", err)
		}

		// Valid sub-millisecond GrantExpiry floors conservatively (never rounds up).
		cfgFloor := validConfig(now)
		cfgFloor.GrantExpiry = now.Add(3000*time.Millisecond + 900*time.Microsecond)
		sFloor, err := auth.NewSession(cfgFloor, now)
		if err != nil {
			t.Fatalf("NewSession valid sub-ms GrantExpiry: %v", err)
		}
		if st := sFloor.Status(clk.Set(now.Add(2999*time.Millisecond + 900*time.Microsecond))); st.State != StateJoining {
			t.Fatalf("expected joining before floored 3000ms bound, got %+v", st)
		}
		if st := sFloor.Status(clk.Set(now.Add(3000 * time.Millisecond))); st.State != StateExpired || st.Reason != ReasonLeaseExpired {
			t.Fatalf("expected expired at floored 3000ms bound (before 3000.9ms), got %+v", st)
		}

		// GrantExpiry == HardExpiry is valid and HardExpiry wins ties.
		tTieBase := clk.Set(now.Add(10 * time.Second))
		cfgTie := validConfig(tTieBase)
		cfgTie.HardExpiry = tTieBase.Add(4 * time.Second)
		cfgTie.GrantExpiry = cfgTie.HardExpiry
		sTie, err := auth.NewSession(cfgTie, tTieBase)
		if err != nil {
			t.Fatalf("NewSession GrantExpiry==HardExpiry: %v", err)
		}
		v := newTestEndpoint(t, 0x31)
		h := newTestEndpoint(t, 0x32)
		vt, _ := sTie.Register(RoleViewer, v.kxPub[:], v.signPub, tTieBase)
		ht, _ := sTie.Register(RoleHost, h.kxPub[:], h.signPub, tTieBase)
		_ = sTie.Admit(RoleViewer, LaneControl, vt.Control, tTieBase)
		_ = sTie.Admit(RoleViewer, LaneMedia, vt.Media, tTieBase)
		_ = sTie.Admit(RoleHost, LaneControl, ht.Control, tTieBase)
		_ = sTie.Admit(RoleHost, LaneMedia, ht.Media, tTieBase)
		tRenew := clk.Set(tTieBase.Add(2 * time.Second))
		_ = sTie.RefreshProgress(tRenew)
		acquireLeaseHelper(t, auth.PublicKey(), sTie, RoleViewer, v, 1, tRenew)
		acquireLeaseHelper(t, auth.PublicKey(), sTie, RoleHost, h, 1, tRenew)

		tEnd := clk.Set(cfgTie.HardExpiry)
		if st := sTie.Status(tEnd); st.State != StateExpired || st.Reason != ReasonHardExpiry {
			t.Fatalf("expected HardExpiry to win tie over GrantExpiry, got %+v", st)
		}
		assertSignedEndedNotice(t, auth.PublicKey(), sTie, tEnd, ReasonHardExpiry, false, cfgTie.HardExpiry.UnixMilli())
	})
}

func TestGrantPreAndPostManifestExpiry(t *testing.T) {
	t.Run("PreManifestExpiryRevokesTicketsAndRetiresFromRelay", func(t *testing.T) {
		now := testBaseTime()
		auth, clk := newTestAuthority(t, now)
		r := NewRelay()
		t.Cleanup(func() { _ = r.Close() })

		cfg := validConfig(now)
		cfg.GrantExpiry = now.Add(4 * time.Second) // narrower than 12s InitialJoinBudget
		sess, err := auth.NewSession(cfg, now)
		if err != nil {
			t.Fatalf("NewSession: %v", err)
		}
		if err := r.Add(sess); err != nil {
			t.Fatalf("Relay.Add: %v", err)
		}

		v := newTestEndpoint(t, 0x11)
		h := newTestEndpoint(t, 0x22)
		vt, err := sess.Register(RoleViewer, v.kxPub[:], v.signPub, now)
		if err != nil {
			t.Fatalf("Register viewer: %v", err)
		}

		tExp := clk.Set(now.Add(4 * time.Second))
		if _, err := sess.Register(RoleHost, h.kxPub[:], h.signPub, tExp); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("Register host at pre-manifest grant expiry expected ErrSessionEnded, got %v", err)
		}
		if err := sess.Admit(RoleViewer, LaneControl, vt.Control, tExp); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("Admit viewer ticket at pre-manifest grant expiry expected ErrSessionEnded, got %v", err)
		}
		st := sess.Status(tExp)
		if st.State != StateExpired || st.Reason != ReasonLeaseExpired || st.ManifestIssued {
			t.Fatalf("expected pre-manifest StateExpired/ReasonLeaseExpired, got %+v", st)
		}
		if _, ok := sess.EndedNotification(tExp); ok {
			t.Fatalf("EndedNotification must not exist before manifest issuance")
		}
		if confirmed := <-sess.Result(); confirmed {
			t.Fatalf("expected Result() false on pre-manifest grant expiry")
		}
		if r.Lookup(sess.ID()) != nil {
			t.Fatalf("expected pre-manifest grant-expired session reaped on Relay.Lookup")
		}
	})

	t.Run("PostManifestJoiningAndActiveExpiryLeaveManifestHardExpiryImmutable", func(t *testing.T) {
		// 1. Post-manifest while still in StateJoining (not all lanes admitted yet).
		now := testBaseTime()
		auth, clk := newTestAuthority(t, now)
		cfgJoin := validConfig(now)
		cfgJoin.GrantExpiry = now.Add(4 * time.Second)
		sJoin, err := auth.NewSession(cfgJoin, now)
		if err != nil {
			t.Fatalf("NewSession: %v", err)
		}
		v := newTestEndpoint(t, 0x12)
		h := newTestEndpoint(t, 0x23)
		vt, _ := sJoin.Register(RoleViewer, v.kxPub[:], v.signPub, now)
		_, _ = sJoin.Register(RoleHost, h.kxPub[:], h.signPub, now)

		manWire, err := sJoin.SignedManifestBytes()
		if err != nil {
			t.Fatalf("SignedManifestBytes: %v", err)
		}
		manBody, err := VerifySigned(auth.PublicKey(), manWire)
		if err != nil {
			t.Fatalf("VerifySigned manifest: %v", err)
		}
		var m Manifest
		if err := json.Unmarshal(manBody, &m); err != nil {
			t.Fatalf("Unmarshal manifest: %v", err)
		}
		if m.HardExpiryMs != cfgJoin.HardExpiry.UnixMilli() {
			t.Fatalf("manifest HardExpiryMs=%d must equal HardExpiry %d, not GrantExpiry", m.HardExpiryMs, cfgJoin.HardExpiry.UnixMilli())
		}

		tJoinExp := clk.Set(now.Add(4 * time.Second))
		if err := sJoin.Admit(RoleViewer, LaneControl, vt.Control, tJoinExp); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("expected ErrSessionEnded after post-manifest grant expiry, got %v", err)
		}
		assertSignedEndedNotice(t, auth.PublicKey(), sJoin, tJoinExp, ReasonLeaseExpired, false, cfgJoin.GrantExpiry.UnixMilli())

		// 2. Active forwarding session expires at GrantExpiry with ReasonLeaseExpired.
		auth2, clk2, sAct, v2, h2, now2 := setupManagedActiveSession(t, 2*time.Second, 15*time.Minute)
		acquireLeaseHelper(t, auth2.PublicKey(), sAct, RoleViewer, v2, 1, now2)
		acquireLeaseHelper(t, auth2.PublicKey(), sAct, RoleHost, h2, 1, now2)
		if !sAct.CanForward(clk2.Set(now2.Add(1500 * time.Millisecond))) {
			t.Fatalf("expected forwarding allowed before GrantExpiry")
		}
		tActExp := clk2.Set(now2.Add(2 * time.Second))
		if sAct.CanForward(tActExp) {
			t.Fatalf("CanForward must be false at GrantExpiry")
		}
		if st := sAct.Status(tActExp); st.State != StateExpired || st.Reason != ReasonLeaseExpired {
			t.Fatalf("expected active session expired with ReasonLeaseExpired, got %+v", st)
		}
		assertSignedEndedNotice(t, auth2.PublicKey(), sAct, tActExp, ReasonLeaseExpired, false, now2.Add(2*time.Second).UnixMilli())
		if confirmed := <-sAct.Result(); confirmed {
			t.Fatalf("expected Result() false on active grant expiry")
		}
	})
}

func TestGrantNearExpiryFinalSignedLeaseCapAndWriteBudgets(t *testing.T) {
	t.Run("FinalSignedLeaseCapSubMsFloorAndSubMillisecondExpiryReasons", func(t *testing.T) {
		auth, clk, sess, viewer, host, now := setupManagedActiveSession(t, 2200*time.Millisecond+850*time.Microsecond, 15*time.Minute)
		wantGrantMs := now.Add(2200 * time.Millisecond).UnixMilli()

		// At t0 + 1000.3ms, remaining to floored 2200.0ms grant bound is 1199.7ms -> TTLMs=1199, ExpiresMs=2200ms.
		t1 := clk.Set(now.Add(1000*time.Millisecond + 300*time.Microsecond))
		vLease1 := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, t1)
		if vLease1.ExpiresMs != wantGrantMs || vLease1.TTLMs != 1199 {
			t.Fatalf("expected grant-capped ExpiresMs=%d TTLMs=1199, got %+v", wantGrantMs, vLease1)
		}
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, t1)

		// At t0 + 2198.4ms, remaining is 1.6ms -> final valid 1ms lease (TTLMs=1).
		tNear := clk.Set(now.Add(2198*time.Millisecond + 400*time.Microsecond))
		vNear := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 2, tNear)
		if vNear.ExpiresMs != wantGrantMs || vNear.TTLMs != 1 {
			t.Fatalf("expected final 1ms grant-capped lease ExpiresMs=%d TTLMs=1, got %+v", wantGrantMs, vNear)
		}

		// Issue challenge while 1.6ms remains, then call IssueLease when only 0.5ms (<1ms) remains -> expires with ReasonLeaseExpired.
		signedSubMs := prepareSignedRenewal(t, sess, RoleViewer, viewer, 3, tNear)
		tSubMs := clk.Set(now.Add(2199*time.Millisecond + 500*time.Microsecond))
		if _, err := sess.IssueLease(RoleViewer, signedSubMs, tSubMs); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("IssueLease with <1ms remaining before grant bound expected ErrSessionEnded, got %v", err)
		}
		if st := sess.Status(tSubMs); st.State != StateExpired || st.Reason != ReasonLeaseExpired {
			t.Fatalf("expected <1ms grant bound to expire with ReasonLeaseExpired, got %+v", st)
		}
		assertSignedEndedNotice(t, auth.PublicKey(), sess, tSubMs, ReasonLeaseExpired, false, tSubMs.UnixMilli())

		// <1ms tie between GrantExpiry and HardExpiry must give ReasonHardExpiry.
		_, clkTie, sTie, vTie, _, nowTie := setupManagedActiveSession(t, 4*time.Second, 4*time.Second)
		tPrepTie := clkTie.Set(nowTie.Add(3998 * time.Millisecond))
		_ = sTie.RefreshProgress(tPrepTie)
		reqTie := prepareSignedRenewal(t, sTie, RoleViewer, vTie, 1, tPrepTie)
		tSubTie := clkTie.Set(nowTie.Add(3999*time.Millisecond + 600*time.Microsecond))
		if _, err := sTie.IssueLease(RoleViewer, reqTie, tSubTie); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("IssueLease <1ms before tied HardExpiry/GrantExpiry expected ErrSessionEnded, got %v", err)
		}
		if st := sTie.Status(tSubTie); st.State != StateExpired || st.Reason != ReasonHardExpiry {
			t.Fatalf("expected <1ms tie to report ReasonHardExpiry, got %+v", st)
		}

		// <1ms when progressDeadline (8s) is narrower than extended GrantExpiry (20s) must give ReasonProgressTimeout.
		authProg, clkProg, sProg, vProg, hProg, nowProg := setupManagedActiveSession(t, 5*time.Second, 15*time.Minute)
		tExt := clkProg.Set(nowProg.Add(3 * time.Second))
		if err := sProg.ExtendGrant(nowProg.Add(20*time.Second), tExt); err != nil {
			t.Fatalf("ExtendGrant: %v", err)
		}
		acquireLeaseHelper(t, authProg.PublicKey(), sProg, RoleViewer, vProg, 1, clkProg.Set(nowProg.Add(6*time.Second)))
		acquireLeaseHelper(t, authProg.PublicKey(), sProg, RoleHost, hProg, 1, clkProg.Set(nowProg.Add(6*time.Second)))
		reqProg := prepareSignedRenewal(t, sProg, RoleViewer, vProg, 2, clkProg.Set(nowProg.Add(7998*time.Millisecond)))
		tSubProg := clkProg.Set(nowProg.Add(7999*time.Millisecond + 600*time.Microsecond))
		if _, err := sProg.IssueLease(RoleViewer, reqProg, tSubProg); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("IssueLease <1ms before progressDeadline expected ErrSessionEnded, got %v", err)
		}
		if st := sProg.Status(tSubProg); st.State != StateExpired || st.Reason != ReasonProgressTimeout {
			t.Fatalf("expected <1ms progress bound to report ReasonProgressTimeout, got %+v", st)
		}
	})

	t.Run("RelayOrdinaryControlAndMediaWriteBudgetsBoundedByGrant", func(t *testing.T) {
		// Pre-lease active session: ordinary control budget is capped by 450ms GrantExpiry (< 3s writeTimeout, 8s progress, 12s join).
		authPre, clkPre, sPre, _, _, nowPre := setupManagedActiveSession(t, 450*time.Millisecond, 15*time.Minute)
		_ = authPre
		if _, ok := sPre.mediaWriteBudget(); ok {
			t.Fatalf("mediaWriteBudget must be false before leases exist")
		}
		cRemPre, cOkPre := sPre.ctrlWriteBudget(ctrlFrameOrdinary, RoleViewer)
		if !cOkPre || cRemPre <= 0 || cRemPre > 450*time.Millisecond {
			t.Fatalf("expected pre-lease ordinary ctrlWriteBudget in (0,450ms], got rem=%v ok=%v", cRemPre, cOkPre)
		}
		clkPre.Set(nowPre.Add(450 * time.Millisecond))
		if _, ok := sPre.ctrlWriteBudget(ctrlFrameOrdinary, RoleViewer); ok {
			t.Fatalf("ordinary ctrlWriteBudget must reject at GrantExpiry")
		}
		if rem, ok := sPre.ctrlWriteBudget(ctrlFrameEnded, RoleViewer); !ok || rem != terminalWriteTimeout {
			t.Fatalf("ctrlFrameEnded budget must remain %v after GrantExpiry, got %v ok=%v", terminalWriteTimeout, rem, ok)
		}

		// Active leased session: media & ordinary control budgets bounded by GrantExpiry and expand only after ExtendGrant + lease renewal.
		auth, clk, sess, viewer, host, now := setupManagedActiveSession(t, 1800*time.Millisecond, 15*time.Minute)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)

		t1650 := clk.Set(now.Add(1650 * time.Millisecond))
		mRem, mOk := sess.mediaWriteBudget()
		if !mOk || mRem != 150*time.Millisecond {
			t.Fatalf("expected mediaWriteBudget=150ms, got rem=%v ok=%v", mRem, mOk)
		}
		cRem, cOk := sess.ctrlWriteBudget(ctrlFrameOrdinary, RoleViewer)
		if !cOk || cRem != 150*time.Millisecond {
			t.Fatalf("expected ordinary ctrlWriteBudget=150ms, got rem=%v ok=%v", cRem, cOk)
		}

		// ExtendGrant alone leaves existing 1800ms leases as the active 150ms budget ceiling until leases renew.
		if err := sess.ExtendGrant(now.Add(5*time.Second), t1650); err != nil {
			t.Fatalf("ExtendGrant: %v", err)
		}
		if mRem2, mOk2 := sess.mediaWriteBudget(); !mOk2 || mRem2 != 150*time.Millisecond {
			t.Fatalf("ExtendGrant must not widen mediaWriteBudget past existing 1800ms leases: rem=%v ok=%v", mRem2, mOk2)
		}
		// Once both roles renew against the extended 5000ms grant, budgets widen accordingly.
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 2, t1650)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 2, t1650)
		if mRem3, mOk3 := sess.mediaWriteBudget(); !mOk3 || mRem3 != 3*time.Second {
			t.Fatalf("expected renewed mediaWriteBudget=3s, got rem=%v ok=%v", mRem3, mOk3)
		}
	})
}

func TestExtendGrantMonotonicityMalformedAndNonResurrection(t *testing.T) {
	t.Run("BeforeEqualAfterOldDeadlineAndImmutableManifestAndHardExpiry", func(t *testing.T) {
		auth, clk, sess, viewer, host, now := setupManagedActiveSession(t, 4*time.Second, 30*time.Second)
		origHard := sess.HardExpiry()
		origManWire, err := sess.SignedManifestBytes()
		if err != nil {
			t.Fatalf("SignedManifestBytes: %v", err)
		}
		origDigest, err := sess.ManifestDigest()
		if err != nil {
			t.Fatalf("ManifestDigest: %v", err)
		}

		t1 := clk.Set(now.Add(time.Second))
		// Equal current deadline (and sub-ms value flooring to equal current deadline) allowed idempotently.
		if err := sess.ExtendGrant(now.Add(4*time.Second), t1); err != nil {
			t.Fatalf("idempotent equal ExtendGrant failed: %v", err)
		}
		if err := sess.ExtendGrant(now.Add(4*time.Second+750*time.Microsecond), t1); err != nil {
			t.Fatalf("idempotent sub-ms equal ExtendGrant failed: %v", err)
		}

		// Shortened deadlines (including sub-ms value flooring 1ms below current 4000ms bound) rejected without altering bound.
		for _, shorter := range []time.Time{
			now.Add(2 * time.Second),
			now.Add(4*time.Second - time.Millisecond),
			now.Add(4*time.Second - 100*time.Microsecond),
		} {
			if err := sess.ExtendGrant(shorter, t1); !errors.Is(err, ErrInvalidScope) {
				t.Fatalf("shortened deadline %v expected ErrInvalidScope, got %v", shorter, err)
			}
		}

		// Advance past 3s -> still alive because 4s bound was not shortened; extend to 9500.9ms (floors to 9500ms).
		t35 := clk.Set(now.Add(3500 * time.Millisecond))
		if err := sess.ExtendGrant(now.Add(9500*time.Millisecond+900*time.Microsecond), t35); err != nil {
			t.Fatalf("valid ExtendGrant to 9500.9ms failed: %v", err)
		}

		// HardExpiry and signed Manifest must remain strictly immutable.
		if !sess.HardExpiry().Equal(origHard) {
			t.Fatalf("HardExpiry mutated: got %v, want %v", sess.HardExpiry(), origHard)
		}
		afterManWire, _ := sess.SignedManifestBytes()
		afterDigest, _ := sess.ManifestDigest()
		if !bytes.Equal(origManWire, afterManWire) || !bytes.Equal(origDigest, afterDigest) {
			t.Fatalf("signed manifest or digest mutated by ExtendGrant")
		}

		// Lease issued at 7s (after RefreshProgress) caps to floored 9500ms new grant bound (TTLMs=2500).
		t7 := clk.Set(now.Add(7 * time.Second))
		if err := sess.RefreshProgress(t7); err != nil {
			t.Fatalf("RefreshProgress: %v", err)
		}
		vLease := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, t7)
		if vLease.ExpiresMs != now.Add(9500*time.Millisecond).UnixMilli() || vLease.TTLMs != 2500 {
			t.Fatalf("expected lease capped at extended 9500ms grant (TTLMs=2500), got %+v", vLease)
		}
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, t7)

		// Extend all the way to HardExpiry succeeds; > HardExpiry rejected.
		t8 := clk.Set(now.Add(8 * time.Second))
		if err := sess.ExtendGrant(origHard.Add(time.Millisecond), t8); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("ExtendGrant > HardExpiry expected ErrInvalidScope, got %v", err)
		}
		if err := sess.ExtendGrant(origHard, t8); err != nil {
			t.Fatalf("ExtendGrant == HardExpiry failed: %v", err)
		}
	})

	t.Run("MalformedDeadlinesRejectedAndDeadlinesAdvanceUnderLockFirst", func(t *testing.T) {
		_, clk, sess, _, _, now := setupManagedActiveSession(t, 4*time.Second, 15*time.Minute)
		t1 := clk.Set(now.Add(time.Second))

		malformed := []time.Time{
			{},
			time.Unix(0, 0).UTC(),
			time.Unix(0, 900_000).UTC(),
			time.Unix(-5, 0).UTC(),
			time.UnixMilli(maxJSSafeInt + 1).UTC(),
			t1.Add(-time.Millisecond),
			t1,
			t1.Add(900 * time.Microsecond),
			now.Add(15*time.Minute + 100*time.Microsecond),
		}
		for i, bad := range malformed {
			if err := sess.ExtendGrant(bad, t1); !errors.Is(err, ErrInvalidScope) {
				t.Fatalf("malformed[%d]=%v expected ErrInvalidScope, got %v", i, bad, err)
			}
		}
		if st := sess.Status(t1); st.State != StateActive {
			t.Fatalf("expected session still active at t1 after rejected malformed deadlines, got %+v", st)
		}

		// Even when supplied deadline is malformed (zero time), caller highwater & advanceLocked
		// MUST run under lock BEFORE extension validation, expiring the session at now+4s.
		if err := sess.ExtendGrant(time.Time{}, now.Add(4*time.Second)); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("ExtendGrant(zero deadline, nowAtExpiry) expected ErrSessionEnded after advancing deadlines first, got %v", err)
		}
		if st := sess.Status(t1); st.State != StateExpired || st.Reason != ReasonLeaseExpired {
			t.Fatalf("expected session permanently expired by advanceLocked before malformed deadline check, got %+v", st)
		}
	})

	t.Run("NonResurrectionAfterGrantExpiryStopOrLaneDrop", func(t *testing.T) {
		// 1. At and after GrantExpiry.
		auth1, clk1, s1, v1, h1, now1 := setupManagedActiveSession(t, 3*time.Second, 15*time.Minute)
		acquireLeaseHelper(t, auth1.PublicKey(), s1, RoleViewer, v1, 1, now1)
		acquireLeaseHelper(t, auth1.PublicKey(), s1, RoleHost, h1, 1, now1)
		tLive1 := clk1.Set(now1.Add(time.Second))
		preV1 := prepareSignedRenewal(t, s1, RoleViewer, v1, 2, tLive1)
		preH1 := prepareSignedRenewal(t, s1, RoleHost, h1, 2, tLive1)

		tExp1 := clk1.Set(now1.Add(3 * time.Second))
		if err := s1.ExtendGrant(now1.Add(5*time.Minute), tExp1); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("ExtendGrant at exact expiry expected ErrSessionEnded, got %v", err)
		}
		tAfter1 := clk1.Set(now1.Add(4 * time.Second))
		if err := s1.ExtendGrant(now1.Add(5*time.Minute), tAfter1); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("ExtendGrant after expiry expected ErrSessionEnded, got %v", err)
		}
		assertRevokedNoRevival(t, s1, preV1, preH1, tAfter1)

		// 2. After Stop (both StateStopping and confirmed StateStopped).
		auth2, clk2, s2, v2, h2, now2 := setupManagedActiveSession(t, 10*time.Second, 15*time.Minute)
		acquireLeaseHelper(t, auth2.PublicKey(), s2, RoleViewer, v2, 1, now2)
		acquireLeaseHelper(t, auth2.PublicKey(), s2, RoleHost, h2, 1, now2)
		tStop2 := clk2.Set(now2.Add(time.Second))
		stopWire, err := s2.Stop(tStop2)
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if err := s2.ExtendGrant(now2.Add(5*time.Minute), tStop2); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("ExtendGrant during StateStopping expected ErrSessionEnded, got %v", err)
		}
		var sn StopNotice
		stopBody, _ := VerifySigned(auth2.PublicKey(), stopWire)
		_ = json.Unmarshal(stopBody, &sn)
		receipt, _ := SignPayload(h2.signPriv, StopConfirmation{Type: TypeStopped, Digest: sn.Digest, Challenge: sn.Challenge})
		tConf2 := clk2.Set(tStop2.Add(500 * time.Millisecond))
		if _, err := s2.ConfirmStop(receipt, tConf2); err != nil {
			t.Fatalf("ConfirmStop: %v", err)
		}
		if err := s2.ExtendGrant(now2.Add(5*time.Minute), tConf2); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("ExtendGrant after StateStopped expected ErrSessionEnded, got %v", err)
		}

		// 3. After lane Disconnect in StateJoining and StateActive.
		now3 := testBaseTime()
		auth3, clk3 := newTestAuthority(t, now3)
		cfg3 := validConfig(now3)
		cfg3.GrantExpiry = now3.Add(10 * time.Second)
		sJoinDrop, _ := auth3.NewSession(cfg3, now3)
		vj := newTestEndpoint(t, 0x41)
		vtj, _ := sJoinDrop.Register(RoleViewer, vj.kxPub[:], vj.signPub, now3)
		_ = sJoinDrop.Admit(RoleViewer, LaneControl, vtj.Control, now3)
		sJoinDrop.Disconnect(RoleViewer, LaneControl, now3)
		if err := sJoinDrop.ExtendGrant(now3.Add(5*time.Minute), clk3.Set(now3.Add(100*time.Millisecond))); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("ExtendGrant after joining lane_dropped expected ErrSessionEnded, got %v", err)
		}

		_, clk4, sActDrop, _, _, now4 := setupManagedActiveSession(t, 10*time.Second, 15*time.Minute)
		sActDrop.Disconnect(RoleHost, LaneControl, now4)
		if err := sActDrop.ExtendGrant(now4.Add(5*time.Minute), clk4.Set(now4.Add(100*time.Millisecond))); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("ExtendGrant after active host-control drop expected ErrSessionEnded, got %v", err)
		}
	})
}

func TestExtendGrantDoesNotExtendExistingLeaseProgressOrJoin(t *testing.T) {
	t.Run("ExistingIssuedLeasesNotExtendedByExtendGrant", func(t *testing.T) {
		auth, clk, sess, viewer, host, now := setupManagedActiveSession(t, 2*time.Second, 15*time.Minute)
		vLease1 := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
		hLease1 := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)
		wantInitExp := now.Add(2 * time.Second)
		if vLease1.TTLMs != 2000 || hLease1.TTLMs != 2000 {
			t.Fatalf("expected initial 2000ms grant-capped leases, got viewer=%d host=%d", vLease1.TTLMs, hLease1.TTLMs)
		}

		// Extend grant to 5m and refresh progress at t0+1s; existing lease expiries must stay at t0+2s.
		t1 := clk.Set(now.Add(time.Second))
		if err := sess.ExtendGrant(now.Add(5*time.Minute), t1); err != nil {
			t.Fatalf("ExtendGrant: %v", err)
		}
		if err := sess.RefreshProgress(t1); err != nil {
			t.Fatalf("RefreshProgress: %v", err)
		}
		st1 := sess.Status(t1)
		if !st1.ViewerLeaseExpires.Equal(wantInitExp) || !st1.HostLeaseExpires.Equal(wantInitExp) {
			t.Fatalf("ExtendGrant altered existing lease expiries: viewer=%v host=%v want=%v", st1.ViewerLeaseExpires, st1.HostLeaseExpires, wantInitExp)
		}

		// Viewer renews at 1.5s (getting full 3000ms lease under extended grant), Host does NOT renew.
		t15 := clk.Set(now.Add(1500 * time.Millisecond))
		vLease2 := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 2, t15)
		if vLease2.TTLMs != MaxLeaseTTLMs {
			t.Fatalf("expected renewed viewer lease TTLMs=%d after ExtendGrant, got %d", MaxLeaseTTLMs, vLease2.TTLMs)
		}
		if !sess.CanForward(clk.Set(now.Add(1900 * time.Millisecond))) {
			t.Fatalf("expected forwarding still live at 1.9s")
		}

		// At t0+2s, Host's unrenewed initial lease expires the session despite extended grant.
		t2 := clk.Set(wantInitExp)
		if sess.CanForward(t2) {
			t.Fatalf("expected forwarding blocked at 2s when unrenewed host lease expired")
		}
		if st2 := sess.Status(t2); st2.State != StateExpired || st2.Reason != ReasonLeaseExpired {
			t.Fatalf("expected ReasonLeaseExpired from unextended host lease at 2s, got %+v", st2)
		}
	})

	t.Run("ProgressAndInitialJoinDeadlinesNotExtendedByExtendGrant", func(t *testing.T) {
		// 1. 8s progress deadline still enforced when ExtendGrant is called without RefreshProgress.
		auth, clk, sess, viewer, host, now := setupManagedActiveSession(t, 5*time.Second, 15*time.Minute)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)

		t25 := clk.Set(now.Add(2500 * time.Millisecond))
		if err := sess.ExtendGrant(now.Add(20*time.Second), t25); err != nil {
			t.Fatalf("ExtendGrant at 2.5s: %v", err)
		}
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 2, t25)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 2, t25)

		t5 := clk.Set(now.Add(5 * time.Second))
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 3, t5)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 3, t5)

		t65 := clk.Set(now.Add(6500 * time.Millisecond))
		if err := sess.ExtendGrant(now.Add(30*time.Second), t65); err != nil {
			t.Fatalf("ExtendGrant at 6.5s: %v", err)
		}
		vClamped := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 4, t65)
		if vClamped.TTLMs != 1500 || vClamped.ExpiresMs != now.Add(MaxProgressAllowance).UnixMilli() {
			t.Fatalf("expected lease still clamped to 8s progressDeadline (TTLMs=1500), got %+v", vClamped)
		}

		t8 := clk.Set(now.Add(MaxProgressAllowance))
		if st := sess.Status(t8); st.State != StateExpired || st.Reason != ReasonProgressTimeout {
			t.Fatalf("expected progress_timeout at 8s despite ExtendGrant, got %+v", st)
		}

		// 2. 12s initial join deadline still enforced when ExtendGrant is called before both first leases exist.
		nowJ := testBaseTime()
		authJ, clkJ := newTestAuthority(t, nowJ)
		cfgJ := validConfig(nowJ)
		cfgJ.GrantExpiry = nowJ.Add(5 * time.Second)
		sJoin, err := authJ.NewSession(cfgJ, nowJ)
		if err != nil {
			t.Fatalf("NewSession join: %v", err)
		}
		v := newTestEndpoint(t, 0x51)
		vt, _ := sJoin.Register(RoleViewer, v.kxPub[:], v.signPub, nowJ)
		_ = sJoin.Admit(RoleViewer, LaneControl, vt.Control, nowJ)

		if err := sJoin.ExtendGrant(nowJ.Add(30*time.Second), clkJ.Set(nowJ.Add(4*time.Second))); err != nil {
			t.Fatalf("ExtendGrant at 4s: %v", err)
		}
		if err := sJoin.ExtendGrant(nowJ.Add(40*time.Second), clkJ.Set(nowJ.Add(11*time.Second))); err != nil {
			t.Fatalf("ExtendGrant at 11s: %v", err)
		}
		t12 := clkJ.Set(nowJ.Add(InitialJoinBudget))
		if err := sJoin.ExtendGrant(nowJ.Add(50*time.Second), t12); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("expected ErrSessionEnded at 12s join deadline, got %v", err)
		}
		if st := sJoin.Status(t12); st.State != StateExpired || st.Reason != ReasonJoinTimeout {
			t.Fatalf("expected join_timeout at 12s despite ExtendGrant, got %+v", st)
		}
	})
}

func TestGrantClockRollbackAndHighwaterBarriers(t *testing.T) {
	t.Run("InvalidCallerTimestampsRejectedAndTrustedExpiryHonored", func(t *testing.T) {
		_, clk, sess, _, _, now := setupManagedActiveSession(t, 4*time.Second, 15*time.Minute)
		for idx, makeBad := range invalidClockCases() {
			if err := sess.ExtendGrant(now.Add(5*time.Minute), makeBad(now)); !errors.Is(err, ErrInvalidTime) {
				t.Fatalf("case %d: expected ErrInvalidTime, got %v", idx, err)
			}
		}
		// Original 4s GrantExpiry was not extended; once trusted clock reaches 4s, invalid-time ExtendGrant advances & expires under lock.
		clk.Set(now.Add(4 * time.Second))
		if err := sess.ExtendGrant(now.Add(5*time.Minute), time.Time{}); !errors.Is(err, ErrInvalidTime) {
			t.Fatalf("expected ErrInvalidTime on zero now at trusted expiry, got %v", err)
		}
		if st := sess.Status(now.Add(4 * time.Second)); st.State != StateExpired || st.Reason != ReasonLeaseExpired {
			t.Fatalf("expected session expired by trusted clock during invalid-time ExtendGrant, got %+v", st)
		}
	})

	t.Run("MonotonicRollbackAndObservedHighwaterDefeatStaleCallerExtension", func(t *testing.T) {
		// 1. Monotonic elapsed time + rolled-back wall clock defeats stale caller timestamp at GrantExpiry.
		auth1, clk1, s1, v1, h1, now1 := setupManagedActiveSession(t, 2500*time.Millisecond, 15*time.Minute)
		acquireLeaseHelper(t, auth1.PublicKey(), s1, RoleViewer, v1, 1, now1)
		acquireLeaseHelper(t, auth1.PublicKey(), s1, RoleHost, h1, 1, now1)

		clk1.AdvanceMonoRollbackWall(2500*time.Millisecond, 10*time.Second)
		staleCaller := now1.Add(400 * time.Millisecond)
		if err := s1.ExtendGrant(now1.Add(5*time.Minute), staleCaller); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("monotonic grant expiry must reject stale-caller ExtendGrant with ErrSessionEnded, got %v", err)
		}
		if s1.CanForward(staleCaller) {
			t.Fatalf("CanForward must be false after monotonic grant expiry")
		}
		if st := s1.Status(staleCaller); st.State != StateExpired || st.Reason != ReasonLeaseExpired {
			t.Fatalf("expected StateExpired/ReasonLeaseExpired via monotonic clock, got %+v", st)
		}

		// 2. Observed caller highwater rejects deadline <= maxNow even when synthetic clock & stale caller are earlier,
		// while still accepting reordered caller timestamp when deadline is nondecreasing and > maxNow.
		_, _, s2, _, _, now2 := setupManagedActiveSession(t, 5*time.Second, 15*time.Minute)
		_ = s2.Status(now2.Add(3 * time.Second)) // maxNow = now2 + 3s (synthetic clk still at now2)

		reorderedNow := now2.Add(time.Second)
		if err := s2.ExtendGrant(now2.Add(2500*time.Millisecond), reorderedNow); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("deadline <= maxNow expected ErrInvalidScope, got %v", err)
		}
		if err := s2.ExtendGrant(now2.Add(8*time.Second), reorderedNow); err != nil {
			t.Fatalf("reordered caller timestamp with valid future nondecreasing deadline failed: %v", err)
		}
	})
}

func TestGrantStopPreemptionTimelyReceiptAndRenewRace(t *testing.T) {
	t.Run("TimelyStopPreservesCleanupConfirmationWindowPastGrantExpiry", func(t *testing.T) {
		auth, clk, sess, viewer, host, now := setupManagedActiveSession(t, 2500*time.Millisecond, 15*time.Minute)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)

		// Timely Stop at t0+2000ms (500ms before GrantExpiry) -> 3s stop confirmation window until t0+5000ms.
		tStop := clk.Set(now.Add(2 * time.Second))
		stopWire, err := sess.Stop(tStop)
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if sess.CanForward(tStop) {
			t.Fatalf("Stop must immediately disable forwarding")
		}
		if _, ok := sess.ctrlWriteBudget(ctrlFrameOrdinary, RoleViewer); ok {
			t.Fatalf("ordinary ctrlWriteBudget must be disabled immediately on Stop")
		}

		var sn StopNotice
		stopBody, err := VerifySigned(auth.PublicKey(), stopWire)
		if err != nil {
			t.Fatalf("VerifySigned StopNotice: %v", err)
		}
		if err := json.Unmarshal(stopBody, &sn); err != nil {
			t.Fatalf("Unmarshal StopNotice: %v", err)
		}
		if sn.DeadlineMs != tStop.Add(StopConfirmBudget).UnixMilli() {
			t.Fatalf("expected full 3s StopNotice deadline %d, got %d", tStop.Add(StopConfirmBudget).UnixMilli(), sn.DeadlineMs)
		}

		// Advance to t0+3500ms: 1s PAST GrantExpiry (2500ms), still 1.5s within StopConfirmBudget (5000ms).
		tPastGrant := clk.Set(now.Add(3500 * time.Millisecond))
		if st := sess.Status(tPastGrant); st.State != StateStopping || st.ForwardingAllowed {
			t.Fatalf("expected StateStopping preserved after GrantExpiry elapsed while stopping, got %+v", st)
		}
		if err := sess.ExtendGrant(now.Add(5*time.Minute), tPastGrant); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("ExtendGrant while stopping expected ErrSessionEnded, got %v", err)
		}
		if _, err := sess.IssueChallenge(RoleHost, tPastGrant); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("IssueChallenge while stopping expected ErrSessionEnded, got %v", err)
		}
		if sRem, sOk := sess.ctrlWriteBudget(ctrlFrameStop, RoleHost); !sOk || sRem != 1500*time.Millisecond {
			t.Fatalf("expected ctrlFrameStop budget=1500ms past GrantExpiry while stopping, got rem=%v ok=%v", sRem, sOk)
		}

		receipt, err := SignPayload(host.signPriv, StopConfirmation{
			Type:      TypeStopped,
			Digest:    sn.Digest,
			Challenge: sn.Challenge,
		})
		if err != nil {
			t.Fatalf("SignPayload receipt: %v", err)
		}
		if _, err := sess.ConfirmStop(receipt, tPastGrant); err != nil {
			t.Fatalf("timely ConfirmStop after GrantExpiry elapsed while stopping failed: %v", err)
		}
		if confirmed := <-sess.Result(); !confirmed {
			t.Fatalf("expected confirmed Result() true")
		}
		if st := sess.Status(tPastGrant); st.State != StateStopped || !st.StopConfirmed || st.Reason != ReasonStopConfirmed {
			t.Fatalf("expected confirmed stopped status, got %+v", st)
		}
		assertSignedEndedNotice(t, auth.PublicKey(), sess, tPastGrant, ReasonStopConfirmed, true, tPastGrant.UnixMilli())

		// Contrast: Stop called AT or AFTER GrantExpiry finds session already StateExpired (no StopNotice / no late receipt).
		authLate, clkLate, sLate, vLate, hLate, nowLate := setupManagedActiveSession(t, 2*time.Second, 15*time.Minute)
		acquireLeaseHelper(t, authLate.PublicKey(), sLate, RoleViewer, vLate, 1, nowLate)
		acquireLeaseHelper(t, authLate.PublicKey(), sLate, RoleHost, hLate, 1, nowLate)
		tAtGrant := clkLate.Set(nowLate.Add(2 * time.Second))
		if _, err := sLate.Stop(tAtGrant); err != nil {
			t.Fatalf("Stop at GrantExpiry: %v", err)
		}
		if _, ok := sLate.StopNotification(); ok {
			t.Fatalf("Stop at GrantExpiry must not issue StopNotification")
		}
		if st := sLate.Status(tAtGrant); st.State != StateExpired || st.Reason != ReasonLeaseExpired {
			t.Fatalf("expected StateExpired/ReasonLeaseExpired when Stop called at GrantExpiry, got %+v", st)
		}
	})

	t.Run("ConcurrentStopExtendGrantAndLeaseRenewalRace", func(t *testing.T) {
		for iter := 0; iter < 16; iter++ {
			auth, clk, sess, viewer, host, now := setupManagedActiveSession(t, 2500*time.Millisecond, 15*time.Minute)
			acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
			acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)

			tRace := clk.Set(now.Add(1500 * time.Millisecond))
			preV := prepareSignedRenewal(t, sess, RoleViewer, viewer, 2, tRace)
			preH := prepareSignedRenewal(t, sess, RoleHost, host, 2, tRace)

			startGate := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(6)
			go func() {
				defer wg.Done()
				<-startGate
				_, _ = sess.Stop(tRace)
			}()
			go func() {
				defer wg.Done()
				<-startGate
				_ = sess.ExtendGrant(now.Add(10*time.Second), tRace)
			}()
			go func() {
				defer wg.Done()
				<-startGate
				_ = sess.ExtendGrant(now.Add(2500*time.Millisecond), tRace)
				_ = sess.ExtendGrant(now.Add(time.Second), tRace)
				_ = sess.ExtendGrant(time.Time{}, tRace)
			}()
			go func() {
				defer wg.Done()
				<-startGate
				_, _ = sess.IssueLease(RoleViewer, preV, tRace)
			}()
			go func() {
				defer wg.Done()
				<-startGate
				_, _ = sess.IssueLease(RoleHost, preH, tRace)
			}()
			go func() {
				defer wg.Done()
				<-startGate
				_ = sess.CanForward(tRace)
				_, _ = sess.mediaWriteBudget()
				_, _ = sess.ctrlWriteBudget(ctrlFrameOrdinary, RoleViewer)
			}()
			close(startGate)
			wg.Wait()

			// After Stop completes, forwarding and renewals must be blocked even past original 2500ms grant,
			// and host receipt at t0+3200ms (past original 2500ms grant, within 3s stop window t0+4500ms) must confirm.
			tAfterGrant := clk.Set(now.Add(3200 * time.Millisecond))
			if sess.CanForward(tAfterGrant) {
				t.Fatalf("iter %d: CanForward must be false after Stop race", iter)
			}
			if err := sess.ExtendGrant(now.Add(20*time.Second), tAfterGrant); !errors.Is(err, ErrSessionEnded) {
				t.Fatalf("iter %d: post-Stop ExtendGrant expected ErrSessionEnded, got %v", iter, err)
			}
			if _, err := sess.IssueChallenge(RoleViewer, tAfterGrant); !errors.Is(err, ErrSessionEnded) {
				t.Fatalf("iter %d: post-Stop IssueChallenge expected ErrSessionEnded, got %v", iter, err)
			}

			stopWire, ok := sess.StopNotification()
			if !ok {
				t.Fatalf("iter %d: expected StopNotification after timely Stop race", iter)
			}
			stopBody, err := VerifySigned(auth.PublicKey(), stopWire)
			if err != nil {
				t.Fatalf("iter %d: VerifySigned StopNotice: %v", iter, err)
			}
			var sn StopNotice
			if err := json.Unmarshal(stopBody, &sn); err != nil {
				t.Fatalf("iter %d: Unmarshal StopNotice: %v", iter, err)
			}
			receipt, err := SignPayload(host.signPriv, StopConfirmation{
				Type:      TypeStopped,
				Digest:    sn.Digest,
				Challenge: sn.Challenge,
			})
			if err != nil {
				t.Fatalf("iter %d: SignPayload receipt: %v", iter, err)
			}
			if _, err := sess.ConfirmStop(receipt, tAfterGrant); err != nil {
				t.Fatalf("iter %d: ConfirmStop failed: %v", iter, err)
			}
			if confirmed := <-sess.Result(); !confirmed {
				t.Fatalf("iter %d: expected confirmed Result() true", iter)
			}
		}
	})
}
