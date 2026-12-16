package managed

import (
	"context"
	"testing"
	"time"
)

func TestStaffFleetIsolation(t *testing.T) {
	cfg, _ := defaultTestConfig(t)
	a, b := cfg.Scope, cfg.Scope
	b.Destination.ClientID++
	b.Destination.AgentID++
	for _, d := range []Destination{a.Destination, {12, 23, 34}, {11, 23, 33}, {11, 0, 34}} {
		if h, err := NewStaffTunnelFleet(cfg, []Destination{d}); err == nil {
			_ = h.Shutdown(context.Background())
			t.Fatal("accepted invalid or duplicate destination")
		}
	}
	clock := newTestTunnelClock()
	fleet, err := newStaffTunnelFleet(cfg, []Destination{b.Destination}, clock.Now, clock.Mono)
	if err != nil {
		t.Fatal(err)
	}
	defer fleet.Shutdown(context.Background())
	post := func(p map[string]any, want string) staffTunnelResponse {
		t.Helper()
		got, _ := postStaffTunnel(t, fleet, p)
		if got.State != want {
			t.Fatalf("%s got %s want %s", p["op"], got.State, want)
		}
		return got
	}
	for _, wrong := range []MilepostScope{
		{Destination: Destination{12, 22, 33}, StaffID: a.StaffID},
		{Destination: Destination{11, 23, 33}, StaffID: a.StaffID},
		{Destination: a.Destination, StaffID: a.StaffID + 1},
	} {
		post(baseOpPayload(wrong, 7, "status", RoleAdmin), staffTunnelUnavailableState)
	}
	start := func(scope MilepostScope) map[string]any {
		t.Helper()
		dev := newTestDeviceIdentity(t)
		opened := baseOpPayload(scope, 7, "registration_open", "")
		opened["public_key"] = dev.pubHex
		opened["nonce"] = dev.bindingHex
		lease := post(opened, "opened").Lease
		poll := baseOpPayload(scope, 7, "poll", "")
		poll["public_key"], poll["lease"] = dev.pubHex, lease
		post(poll, "registered")
		binding := post(baseOpPayload(scope, 7, "status", RoleAdmin), "ready").Binding
		if binding != dev.bindingHex {
			t.Fatal("incorrect binding")
		}
		p := baseOpPayload(scope, 7, "connect", RoleAdmin)
		p["binding"] = binding
		p["attempt"] = post(p, "pending").Attempt
		p["op"] = "progress"
		return p
	}
	first := start(a)
	post(baseOpPayload(b, 7, "status", RoleAdmin), "waiting")
	clock.Advance(30 * time.Second)
	second := start(b)
	post(first, "pending")
	clock.Advance(16 * time.Second)
	post(baseOpPayload(a, 7, "status", RoleAdmin), "waiting")
	post(second, "pending")
	post(first, staffTunnelUnavailableState)
	first["op"] = "stop"
	first["client_id"], first["agent_id"] = b.Destination.ClientID, b.Destination.AgentID
	post(first, staffTunnelUnavailableState)
	post(second, "pending")
	first["client_id"], first["agent_id"] = a.Destination.ClientID, a.Destination.AgentID
	post(first, "stopped")
	post(second, "pending")
	second["op"] = "stop"
	post(second, "stopped")
	if err := fleet.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	post(baseOpPayload(b, 7, "status", RoleAdmin), staffTunnelUnavailableState)
}
