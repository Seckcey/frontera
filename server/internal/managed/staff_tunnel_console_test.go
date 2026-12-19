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
