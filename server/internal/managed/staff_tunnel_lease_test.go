package managed

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/tunnel"
)

func TestStaffTunnelRegistrationLeaseFence(t *testing.T) {
	for _, firstPoll := range []bool{false, true} {
		name := "never applied"
		if firstPoll {
			name = "accepted and renewed"
		}
		t.Run(name, func(t *testing.T) {
			cfg, _ := defaultTestConfig(t)
			clock := newTestTunnelClock()
			h, err := newStaffTunnelHandler(cfg, clock.Now, clock.Mono)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = h.Shutdown(context.Background()) })
			dev, other := newTestDeviceIdentity(t), newTestDeviceIdentity(t)
			const generation = int64(1 << 59)
			nonce := strings.Repeat("a1", staffTunnelKeyBytes)
			open := baseOpPayload(cfg.Scope, generation, "registration_open", "")
			open["public_key"], open["nonce"] = dev.pubHex, nonce
			opened, raw := postStaffTunnel(t, h, open)
			if opened.State != "opened" || opened.Binding != dev.bindingHex || opened.Nonce != nonce || opened.Generation != uint64(generation) ||
				!validLowerHexNonzero(opened.Lease, staffTunnelKeyBytes) {
				t.Fatalf("unexpected lease issuance: %+v", opened)
			}
			assertExactJSONKeys(t, raw, "protocol", "state", "binding", "nonce", "lease", "generation")
			staffStatus := baseOpPayload(cfg.Scope, generation, "status", RoleAdmin)
			if got, _ := postStaffTunnel(t, h, staffStatus); got.State != "waiting" {
				t.Fatal("an open lease must not make staff status ready")
			}

			poll := baseOpPayload(cfg.Scope, generation, "poll", "")
			poll["public_key"], poll["lease"] = dev.pubHex, opened.Lease
			status := baseOpPayload(cfg.Scope, generation+1, "registration_status", "")
			status["public_key"], status["lease"] = dev.pubHex, opened.Lease
			status["nonce"], status["retired_generation"] = strings.Repeat("b2", staffTunnelKeyBytes), generation
			checkStatus := func(expected string) {
				t.Helper()
				got, envelope := postStaffTunnel(t, h, status)
				if got.State != expected || got.Binding != dev.bindingHex || got.Nonce != status["nonce"] || got.Lease != opened.Lease ||
					got.Generation != uint64(generation+1) || got.RetiredGeneration != uint64(generation) {
					t.Fatalf("expected exact %s, got %+v", expected, got)
				}
				assertExactJSONKeys(t, envelope, "protocol", "state", "binding", "nonce", "lease", "generation", "retired_generation")
			}
			timeToExpiry := staffTunnelPendingLeaseLifetime
			if firstPoll {
				if got, _ := postStaffTunnel(t, h, poll); got.State != "registered" {
					t.Fatalf("first poll = %+v", got)
				}
				clock.Advance(milepostOnlineLifetime - time.Second)
				if got, _ := postStaffTunnel(t, h, poll); got.State != "registered" {
					t.Fatalf("renewing poll = %+v", got)
				}
				timeToExpiry = milepostOnlineLifetime
			}
			clock.Advance(timeToExpiry - time.Millisecond)
			checkStatus("pending")
			if got, _ := postStaffTunnel(t, h, open); got != opened {
				t.Fatalf("lost open reply was not idempotent: %+v", got)
			}
			status["public_key"] = other.pubHex
			if got, _ := postStaffTunnel(t, h, status); got.State != staffTunnelUnavailableState {
				t.Fatalf("foreign key read the lease: %+v", got)
			}
			status["public_key"] = dev.pubHex
			clock.Advance(time.Millisecond)
			late := startStaffTunnelPost(t, context.Background(), h, poll)
			checkStatus("expired")
			if got, _ := awaitStaffTunnelPost(t, late, "late poll"); got.State != staffTunnelUnavailableState {
				t.Fatalf("late poll reopened an expired registration: %+v", got)
			}
			status["nonce"] = strings.Repeat("b3", staffTunnelKeyBytes)
			checkStatus("expired")
			if got, _ := postStaffTunnel(t, h, open); got.State != staffTunnelUnavailableState {
				t.Fatalf("old open nonce revived an expired registration: %+v", got)
			}

			newOpens := make([]<-chan *httptest.ResponseRecorder, 0, 2)
			for _, publicKey := range []string{dev.pubHex, other.pubHex} {
				candidate := baseOpPayload(cfg.Scope, generation+1, "registration_open", "")
				candidate["public_key"], candidate["nonce"] = publicKey, strings.Repeat("c4", staffTunnelKeyBytes)
				newOpens = append(newOpens, startStaffTunnelPost(t, context.Background(), h, candidate))
			}
			winners := 0
			for _, request := range newOpens {
				if got, _ := awaitStaffTunnelPost(t, request, "replacement open"); got.State == "opened" {
					if got.Lease == opened.Lease {
						t.Fatal("replacement reused the retired lease")
					}
					winners++
				}
			}
			if winners != 1 {
				t.Fatalf("expected one replacement winner, got %d", winners)
			}
			checkStatus("expired")
			if got, _ := postStaffTunnel(t, h, poll); got.State != staffTunnelUnavailableState {
				t.Fatal("old poll consumed the replacement lease")
			}
		})
	}
}

func TestStaffTunnelRegistrationLeaseRestartFence(t *testing.T) {
	cfg, _ := defaultTestConfig(t)
	clock := newTestTunnelClock()
	first, err := newStaffTunnelHandler(cfg, clock.Now, clock.Mono)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Shutdown(context.Background()) })
	dev := newTestDeviceIdentity(t)
	poll := testStaffTunnelPoll(t, first, cfg.Scope, 1, dev)
	if got, _ := postStaffTunnel(t, first, poll); got.State != "registered" {
		t.Fatalf("initial poll = %+v", got)
	}
	if err := first.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	restarted, err := newStaffTunnelHandler(cfg, clock.Now, clock.Mono)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Shutdown(context.Background()) })
	status := baseOpPayload(cfg.Scope, 1, "registration_status", "")
	status["public_key"], status["lease"] = dev.pubHex, poll["lease"]
	status["nonce"], status["retired_generation"] = strings.Repeat("cc", staffTunnelKeyBytes), 1
	if got, _ := postStaffTunnel(t, restarted, status); got.State != "expired" || got.Lease != poll["lease"] {
		t.Fatalf("restarted gateway did not attest to the old fence: %+v", got)
	}
	replacement := testStaffTunnelPoll(t, restarted, cfg.Scope, 1, dev)
	if replacement["lease"] == poll["lease"] {
		t.Fatal("restarted gateway reused the prior lease")
	}
	if got, _ := postStaffTunnel(t, restarted, poll); got.State != staffTunnelUnavailableState {
		t.Fatalf("restarted gateway accepted the old poll: %+v", got)
	}
	if got, _ := postStaffTunnel(t, restarted, replacement); got.State != "registered" {
		t.Fatalf("restarted gateway denied the new poll: %+v", got)
	}
}

func TestStaffTunnelRegistrationWaitsForDetachedSessionOutcome(t *testing.T) {
	cfg, _ := defaultTestConfig(t)
	clock := newTestTunnelClock()
	h, err := newStaffTunnelHandler(cfg, clock.Now, clock.Mono)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Shutdown(context.Background()) })
	dev := newTestDeviceIdentity(t)
	poll := testStaffTunnelPoll(t, h, cfg.Scope, 1, dev)
	if got, _ := postStaffTunnel(t, h, poll); got.State != "registered" {
		t.Fatalf("initial poll = %+v", got)
	}
	clock.Advance(milepostOnlineLifetime)
	// Model a detached session after broker cleanup has released its reservation
	// but the session itself has yet to reach a terminal state.
	now := clock.Now()
	sess, err := cfg.Authority.NewSession(tunnel.SessionConfig{
		Binding: [32]byte{1}, Purpose: tunnel.PurposeStaff,
		ViewerOrigin: cfg.ViewerOrigin, HostOrigin: cfg.HostOrigin, HardExpiry: now.Add(time.Minute),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.startOutcomeReaderLocked(newStaffTunnelOutcome(sess))
	h.mu.Unlock()
	status := baseOpPayload(cfg.Scope, 1, "registration_status", "")
	status["public_key"], status["lease"] = dev.pubHex, poll["lease"]
	status["nonce"], status["retired_generation"] = strings.Repeat("d4", staffTunnelKeyBytes), 1
	if got, _ := postStaffTunnel(t, h, status); got.State != "pending" {
		t.Fatalf("expiry proof while session outcome was still pending = %+v", got)
	}
	if got := openTestStaffTunnelLease(t, h, cfg.Scope, 1, dev); got.State != staffTunnelUnavailableState {
		t.Fatalf("replacement Open bypassed pending session outcome: %+v", got)
	}
	if _, err := sess.Stop(now); err != nil {
		t.Fatal(err)
	}
	h.outcomeWG.Wait()
	status["nonce"] = strings.Repeat("d5", staffTunnelKeyBytes)
	if got, _ := postStaffTunnel(t, h, status); got.State != "expired" {
		t.Fatalf("terminal session outcome did not release registration status: %+v", got)
	}
}
