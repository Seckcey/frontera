package managed

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestConsoleLockedIsOnlyAnAdvisory(t *testing.T) {
	cfg, _ := defaultTestConfig(t)
	clock := newTestTunnelClock()
	h, err := newStaffTunnelHandler(cfg, clock.Now, clock.Mono)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Shutdown(context.Background()) })
	const generation = 1 << 59
	locked := baseOpPayload(cfg.Scope, generation, "console_locked", "")
	status := baseOpPayload(cfg.Scope, generation, "status", RoleAdmin)
	dev := newTestDeviceIdentity(t)
	connect := baseOpPayload(cfg.Scope, generation, "connect", RoleAdmin)
	connect["binding"] = dev.bindingHex
	expect := func(payload map[string]any, state string) {
		t.Helper()
		got, raw := postStaffTunnel(t, h, payload)
		if got.State != state {
			t.Fatalf("%s = %s, want %s", payload["op"], got.State, state)
		}
		if state == "ready" {
			if got.Binding != dev.bindingHex {
				t.Fatal("wrong binding")
			}
		} else {
			assertExactJSONKeys(t, raw, "protocol", "state")
		}
	}
	for _, name := range []string{"user_id", "role", "public_key", "lease", "binding", "unlocked", "attempt"} {
		locked[name] = "extra"
		body, _ := json.Marshal(locked)
		if _, ok := parseStaffTunnelRequest(body); ok {
			t.Fatalf("accepted %s", name)
		}
		delete(locked, name)
	}
	expect(status, "waiting")
	expect(locked, "locked")
	expect(status, "locked")
	expect(baseOpPayload(cfg.Scope, generation+1, "status", RoleAdmin), "waiting")
	expect(connect, staffTunnelUnavailableState)
	clock.Advance(consoleLockLifetime)
	expect(status, "waiting")
	poll := testStaffTunnelPoll(t, h, cfg.Scope, generation, dev)
	expect(poll, "registered")
	expect(status, "ready")
	other := baseOpPayload(cfg.Scope, generation, "console_locked", "")
	other["agent_id"] = cfg.Scope.Destination.AgentID + 1
	expect(other, staffTunnelUnavailableState)
	expect(status, "ready")
	expect(locked, "locked")
	expect(status, "locked")
	expect(connect, staffTunnelUnavailableState)
	clock.Advance(consoleLockLifetime - time.Millisecond)
	expect(status, "locked")
	expect(poll, "registered")
	expect(status, "locked")
	clock.Advance(time.Millisecond)
	expect(status, "waiting")
	expect(connect, staffTunnelUnavailableState)
	expect(poll, "registered")
	expect(status, "ready")
	clock.Advance(milepostOnlineLifetime - time.Millisecond)
	expect(locked, "locked")
	clock.Advance(consoleLockLifetime)
	expect(status, "waiting")
	expect(poll, staffTunnelUnavailableState)
}

func TestConsoleLockDoesNotResumeAnOldLaunch(t *testing.T) {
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
		t.Fatal(got.State)
	}
	connect := baseOpPayload(cfg.Scope, 1, "connect", RoleAdmin)
	connect["binding"] = dev.bindingHex
	pending, _ := postStaffTunnel(t, h, connect)
	if pending.State != "pending" {
		t.Fatal(pending.State)
	}
	if got, _ := postStaffTunnel(t, h, baseOpPayload(cfg.Scope, 1, "console_locked", "")); got.State != "locked" {
		t.Fatal(got.State)
	}
	clock.Advance(consoleLockLifetime)
	if got, _ := postStaffTunnel(t, h, poll); got.State != "registered" {
		t.Fatal("pre-lock launch was delivered after unlock")
	}
	if got, _ := postStaffTunnel(t, h, connect); got.State != "pending" || got.Attempt == pending.Attempt {
		t.Fatal("new connection must use a fresh attempt")
	}
}

func TestConsoleLockDuringConnect(t *testing.T) {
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
		t.Fatal(got.State)
	}
	h.connectBroker = func(ctx context.Context, actor StaffID, dest Destination) (LaunchTicket, Audit) {
		ticket, audit := h.broker.Connect(ctx, actor, dest)
		if audit.Outcome != Allowed {
			t.Fatal("test must reach a successful broker grant")
		}
		if got, _ := postStaffTunnel(t, h, baseOpPayload(cfg.Scope, 1, "console_locked", "")); got.State != "locked" {
			t.Fatal(got.State)
		}
		return ticket, audit
	}
	connect := baseOpPayload(cfg.Scope, 1, "connect", RoleAdmin)
	connect["binding"] = dev.bindingHex
	if got, _ := postStaffTunnel(t, h, connect); got.State != staffTunnelUnavailableState {
		t.Fatal("issued during lock")
	}
	if got, _ := postStaffTunnel(t, h, poll); got.State != "registered" {
		t.Fatal("leaked pending launch")
	}
}

// Freeze each transition at the point when the lock notification takes the
// mutex. The lock is never a substitute for a signed Stop confirmation.
func TestConsoleLockStopOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		phase staffTunnelAttemptPhase
		want  string
	}{
		{"launch", attemptPhaseLaunch, "stopped"},
		{"proving", attemptPhaseProving, staffTunnelUnavailableState},
		{"creating", attemptPhaseCreatingSession, "stop_unconfirmed"},
		{"register", attemptPhaseRegisterHost, "stop_unconfirmed"},
		{"registering", attemptPhaseRegisteringHost, "stop_unconfirmed"},
		{"registered", attemptPhaseHostRegistered, "stop_unconfirmed"},
		{"claiming", attemptPhaseClaimingViewer, "stop_unconfirmed"},
		{"connected", attemptPhaseConnected, "stop_unconfirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, _ := defaultTestConfig(t)
			h, err := NewStaffTunnelHandler(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = h.Shutdown(context.Background()) })
			dev := newTestDeviceIdentity(t)
			poll := testStaffTunnelPoll(t, h, cfg.Scope, 1, dev)
			if got, _ := postStaffTunnel(t, h, poll); got.State != "registered" {
				t.Fatal(got.State)
			}
			connect := baseOpPayload(cfg.Scope, 1, "connect", RoleTech)
			connect["binding"] = dev.bindingHex
			pending, _ := postStaffTunnel(t, h, connect)
			launch, _ := postStaffTunnel(t, h, poll)
			if pending.State != "pending" || launch.State != "launch" {
				t.Fatal("launch setup")
			}
			if tc.phase >= attemptPhaseRegisterHost {
				prove := baseOpPayload(cfg.Scope, 1, "prove", RoleTech)
				prove["attempt"], prove["public_key"] = pending.Attempt, dev.pubHex
				prove["signature"] = dev.signHexChallenge(t, launch.Challenge)
				reg, _ := postStaffTunnel(t, h, prove)
				if reg.State != "register_required" || reg.Registration == nil {
					t.Fatal("registration setup")
				}
				if tc.phase >= attemptPhaseHostRegistered {
					host := newTestEndpointKeys(t)
					register := baseOpPayload(cfg.Scope, 1, "register_host", RoleTech)
					register["attempt"], register["public_key"], register["session"] = pending.Attempt, dev.pubHex, reg.Session
					register["kx"], register["sign"] = host.kxB64, host.signB64
					register["signature"] = dev.signHostRegistration(t, reg.Registration, host.kx, host.sign)
					if got, _ := postStaffTunnel(t, h, register); got.State != "connected" {
						t.Fatal("host setup")
					}
				}
				if tc.phase == attemptPhaseConnected {
					keys := newTestEndpointKeys(t)
					viewer := baseOpPayload(cfg.Scope, 1, "viewer", RoleTech)
					viewer["attempt"], viewer["binding"] = pending.Attempt, dev.bindingHex
					viewer["kx"], viewer["sign"] = keys.kxB64, keys.signB64
					if got, _ := postStaffTunnel(t, h, viewer); got.State != "connected" {
						t.Fatal("viewer setup")
					}
				}
			}
			h.mu.Lock()
			cur := h.attempt
			switch tc.phase {
			case attemptPhaseProving, attemptPhaseCreatingSession, attemptPhaseRegisteringHost, attemptPhaseClaimingViewer:
				// Simulate a suspended external call, keeping the real attempt and outcome.
				cur.phase = tc.phase
			}
			staged := cur.phase == tc.phase && (tc.phase < attemptPhaseRegisterHost || cur.outcome != nil)
			h.mu.Unlock()
			if !staged {
				t.Fatal("wrong phase or missing outcome")
			}
			if got, _ := postStaffTunnel(t, h, baseOpPayload(cfg.Scope, 1, "console_locked", "")); got.State != "locked" {
				t.Fatal(got.State)
			}
			h.mu.Lock()
			kept := h.attempt == cur
			h.mu.Unlock()
			if kept != (tc.phase == attemptPhaseConnected) {
				t.Fatal("incorrect attempt retention")
			}
			stop := baseOpPayload(cfg.Scope, 1, "stop", RoleTech)
			stop["attempt"], stop["binding"] = pending.Attempt, dev.bindingHex
			got, _ := postStaffTunnel(t, h, stop)
			if got.State != tc.want {
				t.Fatalf("stop = %q, want %q", got.State, tc.want)
			}
		})
	}
}
