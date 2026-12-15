package tunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

type relayTestClock struct {
	mu   sync.Mutex
	wall time.Time
	mono time.Duration
}

func newRelayTestClock(start time.Time) *relayTestClock {
	return &relayTestClock{wall: start.UTC()}
}

func (c *relayTestClock) Now() (time.Time, time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall, c.mono
}

func (c *relayTestClock) Wall() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall
}

func (c *relayTestClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = c.wall.Add(d)
	c.mono += d
	return c.wall
}

func relayTestWaitUntil(t *testing.T, timeout time.Duration, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if fn() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("condition timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func relayTestNewScopedSession(t *testing.T, auth *Authority, sid [16]byte, now, hardExpiry time.Time) *Session {
	t.Helper()
	var binding [32]byte
	binding[0] = 0x55
	sess, err := auth.NewSession(SessionConfig{
		SessionID:    sid,
		Binding:      binding,
		Purpose:      PurposeStaff,
		ViewerOrigin: relayTestViewerOrigin,
		HostOrigin:   relayTestHostOrigin,
		HardExpiry:   hardExpiry,
	}, now)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	return sess
}

func relayTestReadUntilStopNotice(t *testing.T, authPub ed25519.PublicKey, conn *websocket.Conn) StopNotice {
	t.Helper()
	for i := 0; i < 6; i++ {
		raw := relayTestReadText(t, conn, 3*time.Second)
		var probe struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(raw, &probe) == nil && (probe.Type == TypeServerChallenge || probe.Type == TypeServerReady) {
			continue
		}
		body, err := VerifySigned(authPub, raw)
		if err != nil {
			t.Fatalf("VerifySigned while awaiting stop: %v", err)
		}
		if json.Unmarshal(body, &probe) != nil {
			t.Fatalf("unmarshal signed body: %s", string(body))
		}
		if probe.Type == TypeLease {
			continue
		}
		if probe.Type != TypeStop {
			t.Fatalf("unexpected signed type %q awaiting stop", probe.Type)
		}
		var out StopNotice
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("unmarshal StopNotice: %v", err)
		}
		return out
	}
	t.Fatal("did not receive StopNotice within frame budget")
	return StopNotice{}
}

func TestRelaySessionIdentityRemoveRefreshAndCapacity(t *testing.T) {
	t.Run("NeverConnectedRemoveRevokesAndAllowsSameID", func(t *testing.T) {
		env := relayTestNewEnv(t)
		sid := [16]byte{0x41, 0x42, 0x01}
		now := time.Now().UTC()
		s1 := relayTestNewScopedSession(t, env.auth, sid, now, now.Add(2*time.Minute))
		if err := env.relay.Add(s1); err != nil {
			t.Fatalf("Add s1: %v", err)
		}
		vKX, vPub, _ := relayTestGenKeys(t)
		vTix, err := s1.Register(RoleViewer, vKX, vPub, now)
		if err != nil {
			t.Fatalf("Register viewer: %v", err)
		}
		hKX, hPub, _ := relayTestGenKeys(t)
		if _, err := s1.Register(RoleHost, hKX, hPub, now); err != nil {
			t.Fatalf("Register host: %v", err)
		}
		if env.relay.Lookup(sid) != s1 {
			t.Fatal("expected exact pointer s1 from Lookup")
		}
		if err := env.relay.Refresh(sid, now); err != nil {
			t.Fatalf("Refresh before Remove: %v", err)
		}

		env.relay.Remove(sid)
		if env.relay.Lookup(sid) != nil {
			t.Fatal("Lookup must be nil after Remove")
		}
		if err := env.relay.Refresh(sid, time.Now().UTC()); !errors.Is(err, ErrSessionNotFound) {
			t.Fatalf("Refresh after Remove: got %v, want ErrSessionNotFound", err)
		}
		if st := s1.Status(time.Now().UTC()); st.State != StateStopped {
			t.Fatalf("expected s1 revoked on Remove, got %+v", st)
		}
		if confirmed, ok := <-s1.Result(); !ok || confirmed {
			t.Fatalf("expected unconfirmed false result after Remove, got %v ok=%v", confirmed, ok)
		}
		c, _, dErr := relayTestDial(t, env.viewerSrv, relayTestViewerHost, PathControl, http.Header{"Origin": {relayTestViewerOrigin}})
		if dErr != nil {
			t.Fatalf("dial viewer: %v", dErr)
		}
		relayTestWriteText(t, c, []byte(`{"sid":"`+s1.IDString()+`","ticket":"`+vTix.Control+`"}`))
		rCtx, rCancel := context.WithTimeout(context.Background(), time.Second)
		_, _, rErr := c.Read(rCtx)
		rCancel()
		if rErr == nil {
			t.Fatal("revoked s1 ticket must fail admission")
		}

		now2 := time.Now().UTC()
		s2 := relayTestNewScopedSession(t, env.auth, sid, now2, now2.Add(2*time.Minute))
		if err := env.relay.Add(s2); err != nil {
			t.Fatalf("Add same-ID s2 after Remove: %v", err)
		}
		if env.relay.Lookup(sid) != s2 {
			t.Fatal("Lookup must return s2")
		}
	})

	t.Run("ActiveRemoveForbidsReplacementWhileDrainingThenReusesSameID", func(t *testing.T) {
		env := relayTestNewEnv(t)
		sid := [16]byte{0x41, 0x42, 0x02}
		now := time.Now().UTC()
		s1 := relayTestNewScopedSession(t, env.auth, sid, now, now.Add(2*time.Minute))
		if err := env.relay.Add(s1); err != nil {
			t.Fatalf("Add s1: %v", err)
		}
		v1, h1, digest1 := relayTestBootstrap(t, env, s1)

		env.relay.Remove(sid)
		if env.relay.Lookup(sid) != nil {
			t.Fatal("Lookup must be nil immediately after Remove")
		}
		if err := env.relay.Refresh(sid, time.Now().UTC()); !errors.Is(err, ErrSessionNotFound) {
			t.Fatalf("Refresh on removed draining session: got %v, want ErrSessionNotFound", err)
		}

		now2 := time.Now().UTC()
		s2 := relayTestNewScopedSession(t, env.auth, sid, now2, now2.Add(2*time.Minute))
		if err := env.relay.Add(s2); !errors.Is(err, ErrSessionExists) {
			t.Fatalf("replacement while draining must fail with ErrSessionExists, got %v", err)
		}

		vStop := relayTestVerifySigned[StopNotice](t, env.auth.PublicKey(), relayTestReadText(t, v1.ctrl, 3*time.Second))
		hStop := relayTestVerifySigned[StopNotice](t, env.auth.PublicKey(), relayTestReadText(t, h1.ctrl, 3*time.Second))
		if vStop.Digest != digest1 || hStop.Challenge != vStop.Challenge {
			t.Fatalf("unexpected stop notice after Remove: %+v", hStop)
		}
		receipt, err := SignPayload(h1.signPriv, StopConfirmation{Type: TypeStopped, Digest: digest1, Challenge: hStop.Challenge})
		if err != nil {
			t.Fatalf("SignPayload: %v", err)
		}
		relayTestWriteText(t, h1.ctrl, receipt)
		for _, conn := range []*websocket.Conn{v1.ctrl, h1.ctrl} {
			ended := relayTestVerifySigned[EndedNotice](t, env.auth.PublicKey(), relayTestReadText(t, conn, 3*time.Second))
			if !ended.Confirmed || ended.Reason != ReasonStopConfirmed {
				t.Fatalf("expected confirmed ended on draining s1, got %+v", ended)
			}
		}
		if confirmed, ok := <-s1.Result(); !ok || !confirmed {
			t.Fatalf("expected s1 confirmed=true, got %v ok=%v", confirmed, ok)
		}

		relayTestWaitUntil(t, 2*time.Second, func() bool {
			return env.relay.Add(s2) == nil
		})
		if env.relay.Lookup(sid) != s2 {
			t.Fatal("Lookup must point to s2 after s1 finishes draining")
		}
		v2, h2, digest2 := relayTestBootstrap(t, env, s2)
		if digest2 == digest1 {
			t.Fatal("s2 must have its own distinct manifest and hub")
		}
		relayTestAssertBinaryRelay(t, h2.media, v2.media, []byte{0x99, 0x01})
		relayTestWriteText(t, v2.ctrl, []byte(`{"type":"stop"}`))
		_ = relayTestReadUntilStopNotice(t, env.auth.PublicKey(), v2.ctrl)
		h2Stop := relayTestReadUntilStopNotice(t, env.auth.PublicKey(), h2.ctrl)
		receipt2, _ := SignPayload(h2.signPriv, StopConfirmation{Type: TypeStopped, Digest: digest2, Challenge: h2Stop.Challenge})
		relayTestWriteText(t, h2.ctrl, receipt2)
		_ = relayTestReadText(t, v2.ctrl, 3*time.Second)
		_ = relayTestReadText(t, h2.ctrl, 3*time.Second)

		relayTestWaitUntil(t, 2*time.Second, func() bool {
			return env.relay.Lookup(sid) == nil
		})
		if err := env.relay.Refresh(sid, time.Now().UTC()); !errors.Is(err, ErrSessionNotFound) {
			t.Fatalf("expected retired finished s2 to reject Refresh, got %v", err)
		}
	})

	t.Run("NeverConnectedExpiryCapacityReclamationAndShutdownRetirement", func(t *testing.T) {
		auth, err := NewAuthority()
		if err != nil {
			t.Fatalf("NewAuthority: %v", err)
		}
		clk := newRelayTestClock(time.Now().UTC())
		auth.clock = clk
		r := NewRelay()
		t.Cleanup(func() { _ = r.Close() })

		sessions := make([]*Session, maxActiveRelayHubs)
		for i := 0; i < maxActiveRelayHubs; i++ {
			var sid [16]byte
			sid[0] = 0x77
			binary.BigEndian.PutUint32(sid[12:], uint32(i+1))
			s := relayTestNewScopedSession(t, auth, sid, clk.Wall(), clk.Wall().Add(5*time.Minute))
			if err := r.Add(s); err != nil {
				t.Fatalf("Add %d: %v", i, err)
			}
			sessions[i] = s
		}
		extra := relayTestNewScopedSession(t, auth, [16]byte{0x88, 0x01}, clk.Wall(), clk.Wall().Add(5*time.Minute))
		if err := r.Add(extra); !errors.Is(err, ErrInvalidRelay) {
			t.Fatalf("expected capacity exhaustion ErrInvalidRelay, got %v", err)
		}

		clk.Advance(InitialJoinBudget + time.Second)
		if r.Lookup(sessions[0].ID()) != nil {
			t.Fatal("expired never-connected session must retire on Lookup")
		}
		reused := relayTestNewScopedSession(t, auth, sessions[0].ID(), clk.Wall(), clk.Wall().Add(5*time.Minute))
		if err := r.Add(reused); err != nil {
			t.Fatalf("Add reused ID after never-connected expiry: %v", err)
		}
		freshExtra := relayTestNewScopedSession(t, auth, [16]byte{0x88, 0x02}, clk.Wall(), clk.Wall().Add(5*time.Minute))
		if err := r.Add(freshExtra); err != nil {
			t.Fatalf("Add freshExtra after capacity reclamation: %v", err)
		}
		if confirmed, ok := <-sessions[0].Result(); !ok || confirmed {
			t.Fatalf("expired session[0] result: confirmed=%v ok=%v", confirmed, ok)
		}

		if err := r.Close(); err != nil {
			t.Fatalf("Relay.Close: %v", err)
		}
		for _, s := range []*Session{reused, freshExtra} {
			if st := s.Status(clk.Wall()); st.State != StateStopped {
				t.Fatalf("expected never-connected session revoked on shutdown, got %+v", st)
			}
			if confirmed, ok := <-s.Result(); !ok || confirmed {
				t.Fatalf("expected shutdown false result, got %v ok=%v", confirmed, ok)
			}
			if r.Lookup(s.ID()) != nil {
				t.Fatal("Lookup must be nil after Close")
			}
		}
	})
}

func TestRelayConcurrentFirstLeasesAndImmediateMedia(t *testing.T) {
	env := relayTestNewEnv(t)
	authPub := env.auth.PublicKey()
	for iter := 0; iter < 6; iter++ {
		sess := relayTestNewSession(t, env)
		vKX, vPub, vPriv := relayTestGenKeys(t)
		vTix, err := sess.Register(RoleViewer, vKX, vPub, time.Now().UTC())
		if err != nil {
			t.Fatalf("Register viewer: %v", err)
		}
		hKX, hPub, hPriv := relayTestGenKeys(t)
		hTix, err := sess.Register(RoleHost, hKX, hPub, time.Now().UTC())
		if err != nil {
			t.Fatalf("Register host: %v", err)
		}

		vCtrl := relayTestAdmit(t, env.viewerSrv, relayTestViewerHost, relayTestViewerOrigin, PathControl, sess.IDString(), vTix.Control)
		vMedia := relayTestAdmit(t, env.viewerSrv, relayTestViewerHost, relayTestViewerOrigin, PathMedia, sess.IDString(), vTix.Media)
		hMedia := relayTestAdmit(t, env.hostSrv, relayTestHostHTTP, relayTestHostOrigin, PathMedia, sess.IDString(), hTix.Media)
		hCtrl := relayTestAdmit(t, env.hostSrv, relayTestHostHTTP, relayTestHostOrigin, PathControl, sess.IDString(), hTix.Control)

		_ = relayTestVerifySigned[Manifest](t, authPub, relayTestReadText(t, vCtrl, 3*time.Second))
		_ = relayTestVerifySigned[Manifest](t, authPub, relayTestReadText(t, hCtrl, 3*time.Second))
		var vCh1, hCh1 relayTestChallengeMsg
		if err := json.Unmarshal(relayTestReadText(t, vCtrl, 3*time.Second), &vCh1); err != nil {
			t.Fatalf("viewer ch1: %v", err)
		}
		if err := json.Unmarshal(relayTestReadText(t, hCtrl, 3*time.Second), &hCh1); err != nil {
			t.Fatalf("host ch1: %v", err)
		}
		digest, _ := sess.ManifestDigestString()
		vResp, err := SignPayload(vPriv, LeaseChallenge{Type: TypeChallenge, Digest: digest, Role: RoleViewer, Seq: 1, Nonce: vCh1.Nonce})
		if err != nil {
			t.Fatalf("sign viewer ch1: %v", err)
		}
		hResp, err := SignPayload(hPriv, LeaseChallenge{Type: TypeChallenge, Digest: digest, Role: RoleHost, Seq: 1, Nonce: hCh1.Nonce})
		if err != nil {
			t.Fatalf("sign host ch1: %v", err)
		}

		env.relay.mu.Lock()
		hub := env.relay.hubs[sess.ID()]
		env.relay.mu.Unlock()
		stopSync := make(chan struct{})
		var syncWG sync.WaitGroup
		syncWG.Add(1)
		go func() {
			defer syncWG.Done()
			for {
				select {
				case <-stopSync:
					return
				default:
					hub.syncState(hub.now())
					time.Sleep(150 * time.Microsecond)
				}
			}
		}()

		start := make(chan struct{})
		errCh := make(chan error, 2)
		runFirstLease := func(conn *websocket.Conn, req []byte) {
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := conn.Write(ctx, websocket.MessageText, req); err != nil {
				errCh <- err
				return
			}
			for i := 0; i < 3; i++ {
				_, raw, err := conn.Read(ctx)
				if err != nil {
					errCh <- err
					return
				}
				var rdy relayTestReadyMsg
				if json.Unmarshal(raw, &rdy) == nil && rdy.Type == TypeServerReady {
					errCh <- nil
					return
				}
			}
			errCh <- errors.New("missing ready after simultaneous first lease")
		}
		go runFirstLease(vCtrl, vResp)
		go runFirstLease(hCtrl, hResp)
		close(start)
		for i := 0; i < 2; i++ {
			if err := <-errCh; err != nil {
				close(stopSync)
				syncWG.Wait()
				t.Fatalf("iter %d first lease: %v", iter, err)
			}
		}

		// Immediate simultaneous bidirectional binary frames without a second renewal.
		hPayload := []byte{0xaa, byte(iter), 0x01, 0x02}
		vPayload := []byte{0xbb, byte(iter), 0x03, 0x04}
		mediaErr := make(chan error, 4)
		mCtx, mCancel := context.WithTimeout(context.Background(), 3*time.Second)
		go func() { mediaErr <- hMedia.Write(mCtx, websocket.MessageBinary, hPayload) }()
		go func() { mediaErr <- vMedia.Write(mCtx, websocket.MessageBinary, vPayload) }()
		go func() {
			typ, got, err := vMedia.Read(mCtx)
			if err == nil && (typ != websocket.MessageBinary || !bytes.Equal(got, hPayload)) {
				err = errors.New("host->viewer immediate binary mismatch")
			}
			mediaErr <- err
		}()
		go func() {
			typ, got, err := hMedia.Read(mCtx)
			if err == nil && (typ != websocket.MessageBinary || !bytes.Equal(got, vPayload)) {
				err = errors.New("viewer->host immediate binary mismatch")
			}
			mediaErr <- err
		}()
		for i := 0; i < 4; i++ {
			if err := <-mediaErr; err != nil {
				mCancel()
				close(stopSync)
				syncWG.Wait()
				t.Fatalf("iter %d immediate bidirectional media: %v", iter, err)
			}
		}
		mCancel()
		close(stopSync)
		syncWG.Wait()

		_ = vCtrl.CloseNow()
		_ = hCtrl.CloseNow()
		_ = vMedia.CloseNow()
		_ = hMedia.CloseNow()
		<-sess.Result()
	}
}

func TestRelayRenewalConcurrentWithStopAndMediaDrop(t *testing.T) {
	t.Run("StopStraddlingHostRenewalPreservesConfirmedReceipt", func(t *testing.T) {
		env := relayTestNewEnv(t)
		authPub := env.auth.PublicKey()
		for iter := 0; iter < 6; iter++ {
			sess := relayTestNewSession(t, env)
			viewer, host, digest := relayTestBootstrap(t, env, sess)
			hRenew, err := SignPayload(host.signPriv, LeaseChallenge{Type: TypeChallenge, Digest: digest, Role: RoleHost, Seq: 2, Nonce: host.nextNonce})
			if err != nil {
				t.Fatalf("sign host renew: %v", err)
			}
			vRenew, err := SignPayload(viewer.signPriv, LeaseChallenge{Type: TypeChallenge, Digest: digest, Role: RoleViewer, Seq: 2, Nonce: viewer.nextNonce})
			if err != nil {
				t.Fatalf("sign viewer renew: %v", err)
			}

			if iter == 0 {
				// Deterministic straddle: Authority already transitioned to StateStopping before hub.stopping is set.
				if _, err := sess.Stop(sessionNow(sess)); err != nil {
					t.Fatalf("sess.Stop: %v", err)
				}
				relayTestWriteText(t, host.ctrl, hRenew)
			} else {
				start := make(chan struct{})
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					<-start
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancel()
					_ = host.ctrl.Write(ctx, websocket.MessageText, hRenew)
				}()
				go func() {
					defer wg.Done()
					<-start
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancel()
					_ = viewer.ctrl.Write(ctx, websocket.MessageText, vRenew)
					_ = viewer.ctrl.Write(ctx, websocket.MessageText, []byte(`{"type":"stop"}`))
				}()
				close(start)
				wg.Wait()
			}

			vStop := relayTestReadUntilStopNotice(t, authPub, viewer.ctrl)
			hStop := relayTestReadUntilStopNotice(t, authPub, host.ctrl)
			if vStop.Digest != digest || hStop.Challenge != vStop.Challenge {
				t.Fatalf("iter %d stop mismatch: %+v vs %+v", iter, vStop, hStop)
			}
			receipt, err := SignPayload(host.signPriv, StopConfirmation{Type: TypeStopped, Digest: digest, Challenge: hStop.Challenge})
			if err != nil {
				t.Fatalf("sign receipt: %v", err)
			}
			relayTestWriteText(t, host.ctrl, receipt)

			for _, conn := range []*websocket.Conn{viewer.ctrl, host.ctrl} {
				ended := relayTestVerifySigned[EndedNotice](t, authPub, relayTestReadText(t, conn, 3*time.Second))
				if !ended.Confirmed || ended.Reason != ReasonStopConfirmed || ended.Digest != digest {
					t.Fatalf("iter %d expected confirmed ended, got %+v", iter, ended)
				}
			}
			if confirmed, ok := <-sess.Result(); !ok || !confirmed {
				t.Fatalf("iter %d expected confirmed=true result, got %v ok=%v", iter, confirmed, ok)
			}
		}
	})

	t.Run("MediaDropConcurrentWithHostRenewalPreservesConfirmedReceipt", func(t *testing.T) {
		env := relayTestNewEnv(t)
		authPub := env.auth.PublicKey()
		for iter := 0; iter < 6; iter++ {
			sess := relayTestNewSession(t, env)
			viewer, host, digest := relayTestBootstrap(t, env, sess)
			hRenew, err := SignPayload(host.signPriv, LeaseChallenge{Type: TypeChallenge, Digest: digest, Role: RoleHost, Seq: 2, Nonce: host.nextNonce})
			if err != nil {
				t.Fatalf("sign host renew: %v", err)
			}

			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)
			go func(i int) {
				defer wg.Done()
				<-start
				if i%2 == 0 {
					_ = viewer.media.CloseNow()
				} else {
					_ = host.media.CloseNow()
				}
			}(iter)
			go func() {
				defer wg.Done()
				<-start
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = host.ctrl.Write(ctx, websocket.MessageText, hRenew)
			}()
			close(start)
			wg.Wait()

			vStop := relayTestReadUntilStopNotice(t, authPub, viewer.ctrl)
			hStop := relayTestReadUntilStopNotice(t, authPub, host.ctrl)
			if vStop.Digest != digest || hStop.Challenge != vStop.Challenge {
				t.Fatalf("iter %d stop mismatch", iter)
			}
			receipt, err := SignPayload(host.signPriv, StopConfirmation{Type: TypeStopped, Digest: digest, Challenge: hStop.Challenge})
			if err != nil {
				t.Fatalf("sign receipt: %v", err)
			}
			relayTestWriteText(t, host.ctrl, receipt)

			for _, conn := range []*websocket.Conn{viewer.ctrl, host.ctrl} {
				ended := relayTestVerifySigned[EndedNotice](t, authPub, relayTestReadText(t, conn, 3*time.Second))
				if !ended.Confirmed || ended.Reason != ReasonStopConfirmed {
					t.Fatalf("iter %d expected confirmed ended, got %+v", iter, ended)
				}
			}
			if confirmed, ok := <-sess.Result(); !ok || !confirmed {
				t.Fatalf("iter %d expected confirmed=true, got %v ok=%v", iter, confirmed, ok)
			}
		}
	})
}

func TestRelayControlPreemptionWriteDeadlinesAndSaturation(t *testing.T) {
	t.Run("FullControlQueuesPreemptedByStopAndEnded", func(t *testing.T) {
		env := relayTestNewEnv(t)
		sess := relayTestNewSession(t, env)
		viewer, host, digest := relayTestBootstrap(t, env, sess)

		env.relay.mu.Lock()
		hub := env.relay.hubs[sess.ID()]
		env.relay.mu.Unlock()

		filler := challengeFrame("0000000000000000000000000000000000000000000")
		hub.mu.Lock()
		for len(hub.lanes[0][0].ordinary) < ctrlQueueDepth {
			if !hub.lanes[0][0].enqueueOrdinaryLocked(filler) {
				hub.mu.Unlock()
				t.Fatal("unexpected ordinary enqueue failure before capacity")
			}
		}
		for len(hub.lanes[1][0].ordinary) < ctrlQueueDepth {
			if !hub.lanes[1][0].enqueueOrdinaryLocked(filler) {
				hub.mu.Unlock()
				t.Fatal("unexpected host ordinary enqueue failure before capacity")
			}
		}
		if hub.lanes[0][0].enqueueOrdinaryLocked(filler) || hub.lanes[1][0].enqueueOrdinaryLocked(filler) {
			hub.mu.Unlock()
			t.Fatal("expected full ordinary control queue to reject extra message")
		}
		if _, err := sess.Stop(sessionNow(sess)); err != nil {
			hub.mu.Unlock()
			t.Fatalf("sess.Stop: %v", err)
		}
		if len(hub.lanes[0][0].ordinary) != ctrlQueueDepth || len(hub.lanes[1][0].ordinary) != ctrlQueueDepth {
			hub.mu.Unlock()
			t.Fatalf("ordinary queues drained while hub.mu held: viewer=%d host=%d", len(hub.lanes[0][0].ordinary), len(hub.lanes[1][0].ordinary))
		}
		hub.mu.Unlock()
		hub.syncState(hub.now())

		vStop := relayTestReadUntilStopNotice(t, env.auth.PublicKey(), viewer.ctrl)
		hStop := relayTestReadUntilStopNotice(t, env.auth.PublicKey(), host.ctrl)
		if vStop.Digest != digest || hStop.Challenge != vStop.Challenge {
			t.Fatalf("preempted stop mismatch: %+v", hStop)
		}
		receipt, _ := SignPayload(host.signPriv, StopConfirmation{Type: TypeStopped, Digest: digest, Challenge: hStop.Challenge})
		relayTestWriteText(t, host.ctrl, receipt)
		for _, conn := range []*websocket.Conn{viewer.ctrl, host.ctrl} {
			ended := relayTestVerifySigned[EndedNotice](t, env.auth.PublicKey(), relayTestReadText(t, conn, 3*time.Second))
			if !ended.Confirmed || ended.Reason != ReasonStopConfirmed {
				t.Fatalf("expected confirmed ended after preemption, got %+v", ended)
			}
		}
		if confirmed, ok := <-sess.Result(); !ok || !confirmed {
			t.Fatalf("expected confirmed=true, got %v ok=%v", confirmed, ok)
		}

		// Unconfirmed path under full viewer control queue must deliver unconfirmed EndedNotice with no false receipt.
		sess2 := relayTestNewSession(t, env)
		viewer2, _, _ := relayTestBootstrap(t, env, sess2)
		env.relay.mu.Lock()
		hub2 := env.relay.hubs[sess2.ID()]
		env.relay.mu.Unlock()
		hub2.mu.Lock()
		for len(hub2.lanes[0][0].ordinary) < ctrlQueueDepth {
			if !hub2.lanes[0][0].enqueueOrdinaryLocked(filler) {
				hub2.mu.Unlock()
				t.Fatal("unexpected ordinary enqueue failure before capacity")
			}
		}
		if hub2.lanes[0][0].enqueueOrdinaryLocked(filler) {
			hub2.mu.Unlock()
			t.Fatal("expected full ordinary control queue to reject extra message")
		}
		sess2.Disconnect(RoleHost, LaneControl, sessionNow(sess2))
		if len(hub2.lanes[0][0].ordinary) != ctrlQueueDepth {
			hub2.mu.Unlock()
			t.Fatalf("ordinary queue drained while hub2.mu held: viewer=%d", len(hub2.lanes[0][0].ordinary))
		}
		hub2.mu.Unlock()
		hub2.syncState(hub2.now())

		var gotEnded EndedNotice
		for i := 0; i < 4; i++ {
			raw := relayTestReadText(t, viewer2.ctrl, 3*time.Second)
			var probe struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(raw, &probe) == nil && probe.Type == TypeServerChallenge {
				continue
			}
			gotEnded = relayTestVerifySigned[EndedNotice](t, env.auth.PublicKey(), raw)
			break
		}
		if gotEnded.Type != TypeEnded || gotEnded.Confirmed || gotEnded.Reason != ReasonStopUnconfirmed {
			t.Fatalf("expected unconfirmed ended preempting queue, got %+v", gotEnded)
		}
		if confirmed, ok := <-sess2.Result(); !ok || confirmed {
			t.Fatalf("expected false result without host receipt, got %v ok=%v", confirmed, ok)
		}
	})

	t.Run("TrustedClockBoundsWriteDeadlineAtEarlierOfBothLeases", func(t *testing.T) {
		env := relayTestNewEnv(t)
		clk := newRelayTestClock(time.Now().UTC())
		env.auth.clock = clk

		sess := relayTestNewScopedSession(t, env.auth, [16]byte{0x51, 0x01}, clk.Wall(), clk.Wall().Add(10*time.Minute))
		if err := env.relay.Add(sess); err != nil {
			t.Fatalf("Add: %v", err)
		}
		vKX, vPub, vPriv := relayTestGenKeys(t)
		vTix, _ := sess.Register(RoleViewer, vKX, vPub, clk.Wall())
		hKX, hPub, hPriv := relayTestGenKeys(t)
		hTix, _ := sess.Register(RoleHost, hKX, hPub, clk.Wall())

		var viewer, host relayTestPeer
		viewer.signPriv, host.signPriv = vPriv, hPriv
		viewer.ctrl = relayTestAdmit(t, env.viewerSrv, relayTestViewerHost, relayTestViewerOrigin, PathControl, sess.IDString(), vTix.Control)
		viewer.media = relayTestAdmit(t, env.viewerSrv, relayTestViewerHost, relayTestViewerOrigin, PathMedia, sess.IDString(), vTix.Media)
		host.media = relayTestAdmit(t, env.hostSrv, relayTestHostHTTP, relayTestHostOrigin, PathMedia, sess.IDString(), hTix.Media)
		host.ctrl = relayTestAdmit(t, env.hostSrv, relayTestHostHTTP, relayTestHostOrigin, PathControl, sess.IDString(), hTix.Control)

		_ = relayTestReadText(t, viewer.ctrl, 3*time.Second)
		_ = relayTestReadText(t, host.ctrl, 3*time.Second)
		var vCh1, hCh1 relayTestChallengeMsg
		_ = json.Unmarshal(relayTestReadText(t, viewer.ctrl, 3*time.Second), &vCh1)
		_ = json.Unmarshal(relayTestReadText(t, host.ctrl, 3*time.Second), &hCh1)
		digest, _ := sess.ManifestDigestString()
		_ = relayTestAnswerChallenge(t, env.auth.PublicKey(), &viewer, RoleViewer, digest, vCh1.Nonce, 1)
		_ = relayTestAnswerChallenge(t, env.auth.PublicKey(), &host, RoleHost, digest, hCh1.Nonce, 1)
		_ = relayTestReadText(t, viewer.ctrl, 3*time.Second)
		_ = relayTestReadText(t, host.ctrl, 3*time.Second)

		// Advance 800ms and renew ONLY host, leaving viewer lease as the earlier deadline (t0 + 3000ms vs t0 + 3800ms).
		clk.Advance(800 * time.Millisecond)
		_ = relayTestAnswerChallenge(t, env.auth.PublicKey(), &host, RoleHost, digest, host.nextNonce, 2)

		clk.Advance(2050 * time.Millisecond) // t0 + 2850ms => 150ms left on viewer lease, 950ms on host lease, ~10m hard expiry.
		rem, ok := sess.mediaWriteBudget()
		if !ok || rem <= 0 || rem > 150*time.Millisecond {
			t.Fatalf("expected mediaWriteBudget bounded by earlier viewer lease (<=150ms), got rem=%v ok=%v", rem, ok)
		}
		cRem, cOk := sess.ctrlWriteBudget(ctrlFrameOrdinary, RoleViewer)
		if !cOk || cRem <= 0 || cRem > 150*time.Millisecond {
			t.Fatalf("expected ordinary ctrlWriteBudget bounded by earlier viewer lease (<=150ms), got rem=%v ok=%v", cRem, cOk)
		}

		clk.Advance(150 * time.Millisecond) // exact viewer lease expiry
		if _, ok := sess.mediaWriteBudget(); ok {
			t.Fatal("mediaWriteBudget must reject at earlier lease expiry")
		}
		for _, conn := range []*websocket.Conn{viewer.ctrl, host.ctrl} {
			ended := relayTestVerifySigned[EndedNotice](t, env.auth.PublicKey(), relayTestReadText(t, conn, 3*time.Second))
			if ended.Confirmed || ended.Reason != ReasonLeaseExpired {
				t.Fatalf("expected lease_expired ended, got %+v", ended)
			}
		}
		if confirmed, ok := <-sess.Result(); !ok || confirmed {
			t.Fatalf("expected false result on lease expiry, got %v ok=%v", confirmed, ok)
		}
	})

	t.Run("MediaSaturationStopsWithoutCiphertextDropReplayOrFalseReceipt", func(t *testing.T) {
		env := relayTestNewEnv(t)
		sess := relayTestNewSession(t, env)
		viewer, host, _ := relayTestBootstrap(t, env, sess)

		const chunkSize = 65536
		makeFrame := func(seq uint32) []byte {
			b := bytes.Repeat([]byte{byte(seq*31 + 7)}, chunkSize)
			binary.BigEndian.PutUint32(b[:4], seq)
			return b
		}

		// Flood without reading viewer.media until media saturation triggers session stop.
		for seq := uint32(0); seq < 180; seq++ {
			if sess.Status(time.Now().UTC()).State != StateActive {
				break
			}
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			err := host.media.Write(ctx, websocket.MessageBinary, makeFrame(seq))
			cancel()
			if err != nil {
				break
			}
		}

		vStop := relayTestReadUntilStopNotice(t, env.auth.PublicKey(), viewer.ctrl)
		hStop := relayTestReadUntilStopNotice(t, env.auth.PublicKey(), host.ctrl)
		if vStop.Type != TypeStop || hStop.Challenge != vStop.Challenge {
			t.Fatalf("expected StopNotice after media saturation: %+v", vStop)
		}

		// Any frames already delivered before media shutdown must be strictly sequential 0..k-1 with no drop or replay.
		var expectedSeq uint32
		for {
			rCtx, rCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			typ, got, rErr := viewer.media.Read(rCtx)
			rCancel()
			if rErr != nil {
				break
			}
			if typ != websocket.MessageBinary || len(got) != chunkSize {
				t.Fatalf("unexpected media frame typ=%v len=%d", typ, len(got))
			}
			gotSeq := binary.BigEndian.Uint32(got[:4])
			if gotSeq != expectedSeq || !bytes.Equal(got, makeFrame(expectedSeq)) {
				t.Fatalf("ciphertext drop/replay/corruption: got seq %d, want %d", gotSeq, expectedSeq)
			}
			expectedSeq++
		}

		_ = host.ctrl.CloseNow()
		ended := relayTestVerifySigned[EndedNotice](t, env.auth.PublicKey(), relayTestReadText(t, viewer.ctrl, 3*time.Second))
		if ended.Confirmed || ended.Reason != ReasonStopUnconfirmed {
			t.Fatalf("expected unconfirmed ended without host receipt, got %+v", ended)
		}
		if confirmed, ok := <-sess.Result(); !ok || confirmed {
			t.Fatalf("expected confirmed=false, got %v ok=%v", confirmed, ok)
		}
	})
}

type relayTestMuteConn struct {
	net.Conn
	muted *atomic.Bool
}

func (c *relayTestMuteConn) Write(p []byte) (int, error) {
	if c.muted.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func relayTestNewMuteClient(t *testing.T, srv *httptest.Server, muted *atomic.Bool) *http.Client {
	t.Helper()
	addr := srv.Listener.Addr().String()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			c, err := d.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &relayTestMuteConn{Conn: c, muted: muted}, nil
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

func relayTestDialWithClient(t *testing.T, client *http.Client, host, path, origin string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	conn, _, err := websocket.Dial(ctx, "ws://"+host+path, &websocket.DialOptions{
		HTTPClient:      client,
		HTTPHeader:      http.Header{"Origin": {origin}},
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		t.Fatalf("dial %s: %v", path, err)
	}
	conn.SetReadLimit(MaxHostMediaBytes + 1024)
	t.Cleanup(func() { _ = conn.CloseNow() })
	return conn
}

func TestRelayUnresponsivePeerCloseNowAndRelayClose(t *testing.T) {
	t.Run("RejectionClosesDirectlyWhenPeerNeverAnswers", func(t *testing.T) {
		env := relayTestNewEnv(t)
		var muted atomic.Bool
		client := relayTestNewMuteClient(t, env.viewerSrv, &muted)
		conn := relayTestDialWithClient(t, client, relayTestViewerHost, PathControl, relayTestViewerOrigin)

		start := time.Now()
		relayTestWriteText(t, conn, []byte(`{"sid":"bad","ticket":"bad"}`))
		muted.Store(true)

		rCtx, rCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, _, err := conn.Read(rCtx)
		rCancel()
		if err == nil {
			t.Fatal("expected rejected socket to close")
		}
		if elapsed := time.Since(start); elapsed > 750*time.Millisecond {
			t.Fatalf("direct CloseNow on rejection took too long: %v", elapsed)
		}
	})

	t.Run("TerminalWriteClosesDirectlyWhenPeersNeverAnswerClose", func(t *testing.T) {
		env := relayTestNewEnv(t)
		clk := newRelayTestClock(time.Now().UTC())
		env.auth.clock = clk
		sess := relayTestNewScopedSession(t, env.auth, [16]byte{0x61, 0x01}, clk.Wall(), clk.Wall().Add(5*time.Minute))
		if err := env.relay.Add(sess); err != nil {
			t.Fatalf("Add: %v", err)
		}

		var muted atomic.Bool
		vClient := relayTestNewMuteClient(t, env.viewerSrv, &muted)
		hClient := relayTestNewMuteClient(t, env.hostSrv, &muted)
		vKX, vPub, vPriv := relayTestGenKeys(t)
		vTix, _ := sess.Register(RoleViewer, vKX, vPub, clk.Wall())
		hKX, hPub, hPriv := relayTestGenKeys(t)
		hTix, _ := sess.Register(RoleHost, hKX, hPub, clk.Wall())

		var viewer, host relayTestPeer
		viewer.signPriv, host.signPriv = vPriv, hPriv
		viewer.ctrl = relayTestDialWithClient(t, vClient, relayTestViewerHost, PathControl, relayTestViewerOrigin)
		relayTestWriteText(t, viewer.ctrl, []byte(`{"sid":"`+sess.IDString()+`","ticket":"`+vTix.Control+`"}`))
		viewer.media = relayTestDialWithClient(t, vClient, relayTestViewerHost, PathMedia, relayTestViewerOrigin)
		relayTestWriteText(t, viewer.media, []byte(`{"sid":"`+sess.IDString()+`","ticket":"`+vTix.Media+`"}`))
		host.media = relayTestDialWithClient(t, hClient, relayTestHostHTTP, PathMedia, relayTestHostOrigin)
		relayTestWriteText(t, host.media, []byte(`{"sid":"`+sess.IDString()+`","ticket":"`+hTix.Media+`"}`))
		host.ctrl = relayTestDialWithClient(t, hClient, relayTestHostHTTP, PathControl, relayTestHostOrigin)
		relayTestWriteText(t, host.ctrl, []byte(`{"sid":"`+sess.IDString()+`","ticket":"`+hTix.Control+`"}`))

		_ = relayTestReadText(t, viewer.ctrl, 3*time.Second)
		_ = relayTestReadText(t, host.ctrl, 3*time.Second)
		var vCh1, hCh1 relayTestChallengeMsg
		_ = json.Unmarshal(relayTestReadText(t, viewer.ctrl, 3*time.Second), &vCh1)
		_ = json.Unmarshal(relayTestReadText(t, host.ctrl, 3*time.Second), &hCh1)
		digest, _ := sess.ManifestDigestString()
		_ = relayTestAnswerChallenge(t, env.auth.PublicKey(), &viewer, RoleViewer, digest, vCh1.Nonce, 1)
		_ = relayTestAnswerChallenge(t, env.auth.PublicKey(), &host, RoleHost, digest, hCh1.Nonce, 1)
		_ = relayTestReadText(t, viewer.ctrl, 3*time.Second)
		_ = relayTestReadText(t, host.ctrl, 3*time.Second)

		// Peers now stop answering completely; lease expiry must write EndedNotice and CloseNow without 5s close wait.
		muted.Store(true)
		start := time.Now()
		clk.Advance(MaxLeaseTTL + 100*time.Millisecond)
		relayTestWaitUntil(t, 1500*time.Millisecond, func() bool {
			env.relay.mu.Lock()
			_, hasHub := env.relay.hubs[sess.ID()]
			_, hasSess := env.relay.sessions[sess.ID()]
			env.relay.mu.Unlock()
			return !hasHub && !hasSess
		})
		if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
			t.Fatalf("terminal close without peer close handshake took too long: %v", elapsed)
		}
	})

	t.Run("RelayClosePromptWithSilentUnauthAndActiveMutedPeers", func(t *testing.T) {
		env := relayTestNewEnv(t)
		var muted atomic.Bool
		vClient := relayTestNewMuteClient(t, env.viewerSrv, &muted)
		hClient := relayTestNewMuteClient(t, env.hostSrv, &muted)

		sess := relayTestNewSession(t, env)
		vKX, vPub, vPriv := relayTestGenKeys(t)
		vTix, _ := sess.Register(RoleViewer, vKX, vPub, time.Now().UTC())
		hKX, hPub, hPriv := relayTestGenKeys(t)
		hTix, _ := sess.Register(RoleHost, hKX, hPub, time.Now().UTC())

		var viewer, host relayTestPeer
		viewer.signPriv, host.signPriv = vPriv, hPriv
		viewer.ctrl = relayTestDialWithClient(t, vClient, relayTestViewerHost, PathControl, relayTestViewerOrigin)
		relayTestWriteText(t, viewer.ctrl, []byte(`{"sid":"`+sess.IDString()+`","ticket":"`+vTix.Control+`"}`))
		viewer.media = relayTestDialWithClient(t, vClient, relayTestViewerHost, PathMedia, relayTestViewerOrigin)
		relayTestWriteText(t, viewer.media, []byte(`{"sid":"`+sess.IDString()+`","ticket":"`+vTix.Media+`"}`))
		host.media = relayTestDialWithClient(t, hClient, relayTestHostHTTP, PathMedia, relayTestHostOrigin)
		relayTestWriteText(t, host.media, []byte(`{"sid":"`+sess.IDString()+`","ticket":"`+hTix.Media+`"}`))
		host.ctrl = relayTestDialWithClient(t, hClient, relayTestHostHTTP, PathControl, relayTestHostOrigin)
		relayTestWriteText(t, host.ctrl, []byte(`{"sid":"`+sess.IDString()+`","ticket":"`+hTix.Control+`"}`))

		_ = relayTestReadText(t, viewer.ctrl, 3*time.Second)
		_ = relayTestReadText(t, host.ctrl, 3*time.Second)
		var vCh1, hCh1 relayTestChallengeMsg
		_ = json.Unmarshal(relayTestReadText(t, viewer.ctrl, 3*time.Second), &vCh1)
		_ = json.Unmarshal(relayTestReadText(t, host.ctrl, 3*time.Second), &hCh1)
		digest, _ := sess.ManifestDigestString()
		_ = relayTestAnswerChallenge(t, env.auth.PublicKey(), &viewer, RoleViewer, digest, vCh1.Nonce, 1)
		_ = relayTestAnswerChallenge(t, env.auth.PublicKey(), &host, RoleHost, digest, hCh1.Nonce, 1)
		_ = relayTestReadText(t, viewer.ctrl, 3*time.Second)
		_ = relayTestReadText(t, host.ctrl, 3*time.Second)

		// Also open an unauthenticated socket that never sends an admission frame.
		_ = relayTestDialWithClient(t, vClient, relayTestViewerHost, PathControl, relayTestViewerOrigin)
		muted.Store(true)

		start := time.Now()
		if err := env.relay.Close(); err != nil {
			t.Fatalf("Relay.Close: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 750*time.Millisecond {
			t.Fatalf("Relay.Close blocked on unresponsive peers: %v", elapsed)
		}
		if confirmed, ok := <-sess.Result(); !ok || confirmed {
			t.Fatalf("expected unconfirmed false result after Relay.Close, got %v ok=%v", confirmed, ok)
		}
	})
}
