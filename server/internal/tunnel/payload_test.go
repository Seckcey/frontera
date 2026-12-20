package tunnel

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// setupPayloadSession is an active session of one payload with a clock of its own. A zero grant leaves it without one.
func setupPayloadSession(t *testing.T, payload Payload, grant time.Duration, pair ...string) (*Authority, *testClock, *Session, testEndpoint, testEndpoint, time.Time) {
	t.Helper()
	now := testBaseTime()
	auth, clk := newTestAuthority(t, now)
	cfg := validConfig(now)
	cfg.Payload = payload
	if len(pair) == 1 {
		cfg.DirectPair = pair[0]
	}
	cfg.HardExpiry = now.Add(30 * time.Minute)
	if grant != 0 {
		cfg.GrantExpiry = now.Add(grant)
	}
	sess, err := auth.NewSession(cfg, now)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	ends := map[Role]testEndpoint{}
	for _, role := range []Role{RoleViewer, RoleHost} {
		end := newTestEndpoint(t, 0)
		if end.tickets, err = sess.Register(role, end.kxPub[:], end.signPub, now); err != nil {
			t.Fatalf("Register %s: %v", role, err)
		}
		ends[role] = end
	}
	for role, end := range ends {
		if err := sess.Admit(role, LaneControl, end.tickets.Control, now); err != nil {
			t.Fatalf("Admit %s control: %v", role, err)
		}
		if err := sess.Admit(role, LaneMedia, end.tickets.Media, now); err != nil {
			t.Fatalf("Admit %s media: %v", role, err)
		}
	}
	return auth, clk, sess, ends[RoleViewer], ends[RoleHost], now
}

var payloadTimes = []struct {
	payload                Payload
	lease, progress, write time.Duration
}{
	{PayloadNone, 3 * time.Second, 8 * time.Second, 3 * time.Second},
	{PayloadConsoleV1, 3 * time.Second, 8 * time.Second, 3 * time.Second},
	{PayloadConsoleV2, 10 * time.Second, 15 * time.Second, 12 * time.Second},
	{PayloadConsoleV3, 10 * time.Second, 15 * time.Second, 12 * time.Second},
}

func TestDirectPairBoundToSignedGrant(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	_, _, s, _, _, _ := setupPayloadSession(t, PayloadConsoleV3, 0, pin)
	wire, err := s.SignedManifestBytes()
	if err != nil {
		t.Fatal(err)
	}
	body, err := VerifySigned(s.AuthorityPublicKey(), wire)
	var m Manifest
	if err != nil || json.Unmarshal(body, &m) != nil || m.DirectPair != pin {
		t.Fatal("pair not bound to signed manifest")
	}
	now := testBaseTime()
	a, _ := newTestAuthority(t, now)
	for _, wrong := range []string{pin, strings.ToUpper(pin), pin[:63], strings.Repeat("0", 64)} {
		cfg := validConfig(now)
		cfg.Payload, cfg.DirectPair = PayloadConsoleV3, wrong
		if wrong == pin {
			cfg.Payload = PayloadConsoleV2
		}
		if _, err := a.NewSession(cfg, now); err == nil {
			t.Fatal("accepted mismatched pair")
		}
	}
}

func TestPayloadIsKnownAndSignedExactly(t *testing.T) {
	now := testBaseTime()
	auth, _ := newTestAuthority(t, now)
	for _, wrong := range []Payload{"frontera_console_v4", "frontera_console_v3,frontera_console_v2", "frontera_console", "FRONTERA_CONSOLE_V2", " frontera_console_v2", "frontera_console_v1,frontera_console_v2", "none"} {
		cfg := validConfig(now)
		cfg.Payload = wrong
		if _, err := auth.NewSession(cfg, now); !errors.Is(err, ErrInvalidScope) || wrong.Valid() || wrong.Console() {
			t.Fatalf("payload %q is accepted: %v", wrong, err)
		}
	}
	for _, test := range payloadTimes {
		_, _, sess, _, _, _ := setupPayloadSession(t, test.payload, 0)
		wire, err := sess.SignedManifestBytes()
		if err != nil {
			t.Fatal(err)
		}
		body, err := VerifySigned(sess.AuthorityPublicKey(), wire)
		if err != nil {
			t.Fatal(err)
		}
		var manifest Manifest
		if err := json.Unmarshal(body, &manifest); err != nil {
			t.Fatal(err)
		}
		// A session without a payload does not name one, not even an empty one.
		if manifest.Payload != test.payload || strings.Contains(string(body), "payload") != test.payload.Console() || !test.payload.Valid() {
			t.Fatalf("manifest of %q = %s", test.payload, body)
		}
	}
}

// 10,000 ms for the second console payload and 3,000 ms for everything else. One millisecond more never comes out.
func TestLeaseLengthBelongsToThePayload(t *testing.T) {
	for _, test := range payloadTimes {
		t.Run(string(test.payload)+"/", func(t *testing.T) {
			auth, clk, sess, viewer, host, now := setupPayloadSession(t, test.payload, 0)
			acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)
			limit := test.lease.Milliseconds()
			for seq, part := range []time.Duration{0, 1, 999 * time.Microsecond, time.Millisecond - 1, time.Millisecond} {
				at := now.Add(part)
				lease := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, uint64(seq+1), at)
				whole := part%time.Millisecond == 0
				if lease.TTLMs > limit || (whole && lease.TTLMs != limit) || lease.TTLMs < limit-1 || lease.ExpiresMs != at.Add(test.lease).UnixMilli() {
					t.Fatalf("lease at +%v = %d ms until %d", part, lease.TTLMs, lease.ExpiresMs)
				}
			}

			// The host was served first, so its lease is the one that ends the session, to the millisecond.
			if at := clk.Set(now.Add(test.lease - time.Millisecond)); !sess.CanForward(at) {
				t.Fatal("ended before the lease did")
			}
			at := clk.Set(now.Add(test.lease))
			if status := sess.Status(at); status.ForwardingAllowed || status.State != StateExpired || status.Reason != ReasonLeaseExpired {
				t.Fatalf("after the lease: %+v", status)
			}
			if test.payload == PayloadConsoleV3 {
				end, _ := sess.EndedNotification(at)
				r, e := DecodeDirect(end, DirectAuthority)
				if e != nil || r.Reason != 5 || !directVerified(end, DirectAuthority, sess.verifyDirect) {
					t.Fatal("missing v3 expiry")
				}
			} else {
				assertSignedEndedNotice(t, auth.PublicKey(), sess, at, ReasonLeaseExpired, false, now.Add(test.lease).UnixMilli())
			}
			if _, err := sess.IssueChallenge(RoleHost, at); !errors.Is(err, ErrSessionEnded) {
				t.Fatalf("a challenge after the end: %v", err)
			}
		})
	}
}

func TestProgressAllowanceBelongsToThePayload(t *testing.T) {
	for _, test := range payloadTimes {
		for _, refreshed := range []bool{false, true} {
			auth, clk, sess, viewer, host, now := setupPayloadSession(t, test.payload, 0)
			end := now.Add(test.progress)
			// Both ends go on renewing. Without the browser's word the session ends all the same, and no lease reaches beyond that.
			for seq, at := uint64(1), now; at.Before(end); seq, at = seq+1, at.Add(250*time.Millisecond) {
				clk.Set(at)
				if refreshed && at.Equal(now.Add(2*time.Second)) {
					if err := sess.RefreshProgress(at); err != nil {
						t.Fatal(err)
					}
					end = at.Add(test.progress)
				}
				for role, with := range map[Role]testEndpoint{RoleViewer: viewer, RoleHost: host} {
					want := minTime(at.Add(test.lease), end)
					if lease := acquireLeaseHelper(t, auth.PublicKey(), sess, role, with, seq, at); lease.ExpiresMs != want.UnixMilli() || lease.TTLMs != want.Sub(at).Milliseconds() {
						t.Fatalf("%q at +%v: lease until +%v, want +%v", test.payload, at.Sub(now), time.UnixMilli(lease.ExpiresMs).Sub(now), want.Sub(now))
					}
				}
			}
			if status := sess.Status(clk.Set(end.Add(-time.Millisecond))); status.State != StateActive {
				t.Fatalf("%q ended early: %+v", test.payload, status)
			}
			if status := sess.Status(clk.Set(end)); status.State != StateExpired || status.StopConfirmed {
				t.Fatalf("%q outlived the browser: %+v", test.payload, status)
			}
			if err := sess.RefreshProgress(end); !errors.Is(err, ErrSessionEnded) {
				t.Fatalf("a late word revived it: %v", err)
			}
		}
	}
}

// Every other authority still cuts a lease and a write short, and Stop has the time that it always had.
func TestWriteBudgetsBelongToThePayload(t *testing.T) {
	for _, test := range payloadTimes {
		t.Run(string(test.payload)+"/", func(t *testing.T) {
			auth, clk, sess, viewer, host, now := setupPayloadSession(t, test.payload, 40*time.Second)
			if rem, ok := sess.ctrlWriteBudget(ctrlFrameOrdinary, RoleViewer); !ok || rem != min(test.write, test.progress, InitialJoinBudget) {
				t.Fatalf("ordinary write before the leases = %v", rem)
			}
			acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)
			at := now.Add(300 * time.Millisecond)
			acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, at)
			// Never longer than what the earlier of both leases has left.
			want := min(test.write, test.lease-300*time.Millisecond)
			for _, role := range []Role{RoleViewer, RoleHost} {
				if rem, ok := sess.ctrlWriteBudget(ctrlFrameOrdinary, role); !ok || rem != want {
					t.Fatalf("ordinary write to the %s = %v, want %v", role, rem, want)
				}
			}
			if rem, ok := sess.mediaWriteBudget(); !ok || rem != test.lease-300*time.Millisecond {
				t.Fatalf("media write = %v", rem)
			}

			// The grant of the PC is nearer than the lease.
			at = now
			for seq := uint64(2); ; seq++ {
				at = at.Add(time.Second)
				if !at.Before(now.Add(39 * time.Second)) {
					break
				}
				clk.Set(at)
				if err := sess.RefreshProgress(at); err != nil {
					t.Fatal(err)
				}
				acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, seq, at)
				acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, seq, at)
			}
			at = clk.Set(now.Add(39 * time.Second))
			if rem, ok := sess.ctrlWriteBudget(ctrlFrameOrdinary, RoleViewer); !ok || rem != time.Second {
				t.Fatalf("ordinary write before the grant ends = %v", rem)
			}
			if rem, ok := sess.mediaWriteBudget(); !ok || rem != time.Second {
				t.Fatalf("media write before the grant ends = %v", rem)
			}

			wire, err := sess.Stop(at)
			if err != nil {
				t.Fatal(err)
			}
			var deadline int64
			if test.payload == PayloadConsoleV3 {
				r, err := DecodeDirect(wire, DirectAuthority)
				if err != nil {
					t.Fatal(err)
				}
				deadline = int64(r.Deadline)
			} else {
				deadline = relayTestVerifySigned[StopNotice](t, auth.PublicKey(), wire).DeadlineMs
			}
			if deadline != at.Add(3*time.Second).UnixMilli() {
				t.Fatal("wrong deadline")
			}
			for _, kind := range []ctrlFrameKind{ctrlFrameStop, ctrlFrameManifest} {
				if rem, ok := sess.ctrlWriteBudget(kind, RoleHost); !ok || rem != 3*time.Second {
					t.Fatalf("write %d during Stop = %v", kind, rem)
				}
			}
			if _, ok := sess.ctrlWriteBudget(ctrlFrameOrdinary, RoleHost); ok {
				t.Fatal("something ordinary is written during Stop")
			}
			if rem, ok := sess.ctrlWriteBudget(ctrlFrameEnded, RoleHost); !ok || rem != time.Second {
				t.Fatalf("last write = %v", rem)
			}
			if status := sess.Status(clk.Set(at.Add(3 * time.Second))); status.State != StateStopped || status.StopConfirmed || status.Reason != ReasonStopUnconfirmed {
				t.Fatalf("after the time for Stop: %+v", status)
			}
		})
	}
}

// Grants come in steps. Between two of them a lease is as long as ever, and it ends with the grant when no further one comes.
func TestLongLeaseHoldsBetweenGrants(t *testing.T) {
	const online, every = 45 * time.Second, 15 * time.Second    // The PC is known for 45 s after each poll. It asks again every 15 s.
	for _, late := range []time.Duration{0, 12 * time.Second} { // The longest that such a request may take.
		auth, clk, sess, viewer, host, now := setupPayloadSession(t, PayloadConsoleV2, online)
		granted, asked, seq := now.Add(online), now, uint64(0)
		for at := now; at.Before(now.Add(3 * time.Minute)); at = at.Add(260 * time.Millisecond) {
			clk.Set(at)
			if at.Sub(asked) >= every+late {
				asked, granted = asked.Add(every), at.Add(online-time.Second) // One poll interval old.
				if err := sess.ExtendGrant(granted, at); err != nil {
					t.Fatal(err)
				}
			}
			if err := sess.RefreshProgress(at); err != nil {
				t.Fatal(err)
			}
			seq++
			for role, end := range map[Role]testEndpoint{RoleViewer: viewer, RoleHost: host} {
				if lease := acquireLeaseHelper(t, auth.PublicKey(), sess, role, end, seq, at); lease.TTLMs != 10_000 {
					t.Fatalf("late %v: lease of %d ms at +%v", late, lease.TTLMs, at.Sub(now))
				}
			}
		}
		for at := now.Add(3 * time.Minute); ; at = at.Add(260 * time.Millisecond) { // No further grant.
			clk.Set(at)
			if !at.Before(granted) {
				break
			}
			if err := sess.RefreshProgress(at); err != nil {
				t.Fatal(err)
			}
			seq++
			for role, end := range map[Role]testEndpoint{RoleViewer: viewer, RoleHost: host} {
				want := min(10*time.Second, granted.Sub(at)).Milliseconds()
				if want == 0 {
					continue
				}
				if lease := acquireLeaseHelper(t, auth.PublicKey(), sess, role, end, seq, at); lease.TTLMs != want {
					t.Fatalf("lease of %d ms with %d ms of the grant left", lease.TTLMs, want)
				}
			}
		}
		if status := sess.Status(clk.Set(granted)); status.State != StateExpired || status.Reason != ReasonLeaseExpired {
			t.Fatalf("after the last grant: %+v", status)
		}
	}
}
