package main

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestPrivateTURNAddresses(t *testing.T) {
	relay := netip.MustParseAddr("100.64.10.1")
	host := netip.MustParseAddr("100.64.10.2")
	viewer := netip.MustParseAddr("100.127.255.254")
	if err := validatePrivateRelayAddresses(relay, host, viewer); err != nil {
		t.Fatal(err)
	}
	if err := validatePrivateRelayAddresses(relay, host, host); err != nil {
		t.Fatalf("explicit single-client test scope was rejected: %v", err)
	}
	for _, bad := range []string{
		"0.0.0.0", "127.0.0.1", "10.0.0.1", "192.168.0.1", "100.63.255.255", "100.128.0.0",
		"::1", "::ffff:100.64.10.3", "fe80::1%tailscale0",
	} {
		ip := netip.MustParseAddr(bad)
		if validatePrivateRelayAddresses(ip, host, viewer) == nil ||
			validatePrivateRelayAddresses(relay, ip, viewer) == nil ||
			validatePrivateRelayAddresses(relay, host, ip) == nil {
			t.Errorf("private TURN accepted out-of-scope address %s", ip)
		}
	}
	if validatePrivateRelayAddresses(relay, relay, viewer) == nil ||
		validatePrivateRelayAddresses(relay, host, relay) == nil ||
		validatePrivateRelayAddresses(relay, host, netip.Addr{}) == nil {
		t.Fatal("private TURN admitted a relay IP as a client or an unset address")
	}
	if r, err := startPrivateRelay(turnLoopback, host, viewer); r != nil || err == nil {
		t.Fatal("private TURN opened a loopback listener")
	}
	if c, err := listenRelayUDP(netip.IPv4Unspecified()); c != nil || err == nil {
		t.Fatal("TURN opened a wildcard socket")
	}
}

func scopedLoopbackTURN(t *testing.T, lifetime time.Duration) (*testRelay, netip.Addr, netip.Addr) {
	t.Helper()
	host := netip.MustParseAddr("127.0.0.2")
	viewer := netip.MustParseAddr("127.0.0.3")
	relay, err := startScopedRelay(turnLoopback, host, viewer, lifetime)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTURNWithin(t, relay) })
	return relay, host, viewer
}

func closeTURNWithin(t *testing.T, relay *testRelay) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		relay.close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("TURN shutdown did not finish")
	}
}

func TestPrivateTURNFiltersListenerBeforeSTUN(t *testing.T) {
	relay, host, viewer := scopedLoopbackTURN(t, turnAllocationLifetime)
	endpoint := net.UDPAddrFromAddrPort(loopbackTURNEndpoint(t, relay.url, turnLoopback))
	// STUN Binding and unauthenticated TURN Allocate, each with a synthetic transaction ID.
	binding := []byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	allocate := []byte{0, 3, 0, 8, 0x21, 0x12, 0xa4, 0x42, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
		0, 0x19, 0, 4, 17, 0, 0, 0}
	for _, source := range []struct {
		ip      netip.Addr
		allowed bool
	}{
		{netip.MustParseAddr("127.0.0.4"), false},
		{turnLoopback, false},
		{host, true},
		{viewer, true},
	} {
		t.Run(source.ip.String(), func(t *testing.T) {
			socket := loopbackUDPSocket(t, source.ip)
			for _, request := range [][]byte{binding, allocate} {
				if _, err := socket.WriteToUDP(request, endpoint); err != nil {
					t.Fatal(err)
				}
				if !source.allowed {
					expectNoPacket(t, socket)
					continue
				}
				if err := socket.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
					t.Fatal(err)
				}
				var response [256]byte
				n, from, err := socket.ReadFromUDP(response[:])
				if err != nil || n < 20 || from.String() != endpoint.String() ||
					string(response[8:20]) != string(request[8:20]) {
					t.Fatalf("allowed source did not receive its TURN control response: %v", err)
				}
			}
		})
	}
}

func expectTURNPacket(t *testing.T, source, target net.PacketConn, text string) {
	t.Helper()
	if _, err := source.WriteTo([]byte(text), target.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err := target.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var data [64]byte
	size, from, err := target.ReadFrom(data[:])
	if err != nil || string(data[:size]) != text || from.String() != source.LocalAddr().String() {
		t.Fatalf("authorized TURN traffic did not arrive: %v", err)
	}
}

func TestPrivateTURNIsolationAndRevocation(t *testing.T) {
	relay, host, viewer := scopedLoopbackTURN(t, turnAllocationLifetime)
	ice := relay.issue(time.Now().Add(time.Minute))
	firstClient, first, err := allocateScopedForTest(t, ice, turnLoopback, host)
	if err != nil {
		t.Fatal(err)
	}
	secondClient, second, err := allocateScopedForTest(t, ice, turnLoopback, viewer)
	if err != nil {
		t.Fatal(err)
	}
	if err := firstClient.CreatePermission(second.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err := secondClient.CreatePermission(first.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	expectTURNPacket(t, first, second, "host to viewer")
	expectTURNPacket(t, second, first, "viewer to host")

	unrelatedService := loopbackUDPSocket(t, turnLoopback)
	if _, err := first.WriteTo([]byte("unrelated port"), unrelatedService.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	expectNoPacket(t, unrelatedService)
	if _, err := unrelatedService.WriteTo([]byte("unrelated inbound port"), second.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	expectNoPacket(t, second)
	if _, err := first.WriteTo([]byte("self loop"), first.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	expectNoPacket(t, first)

	direct := loopbackUDPSocket(t, viewer)
	if _, err := first.WriteTo([]byte("direct peer"), direct.LocalAddr()); err == nil {
		t.Fatal("TURN permitted a client address as a relay peer")
	}
	expectNoPacket(t, direct)

	otherICE := relay.issue(time.Now().Add(time.Minute))
	otherClient, other, err := allocateScopedForTest(t, otherICE, turnLoopback, viewer)
	if err != nil {
		t.Fatal(err)
	}
	if err := otherClient.CreatePermission(first.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if _, err := first.WriteTo([]byte("other session"), other.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	expectNoPacket(t, other)

	relay.revoke(ice.Username)
	if _, conn, err := allocateScopedForTest(t, ice, turnLoopback, host); conn != nil || err == nil {
		t.Fatal("private TURN reused a revoked credential")
	}
	relay.mu.Lock()
	deadHost := relay.ports[relayPort(first.LocalAddr(), turnLoopback)]
	deadViewer := relay.ports[relayPort(second.LocalAddr(), turnLoopback)]
	liveOther := relay.ports[relayPort(other.LocalAddr(), turnLoopback)]
	relay.mu.Unlock()
	if deadHost != nil || deadViewer != nil || liveOther == nil {
		t.Fatal("private TURN revocation did not close just the revoked session's sockets")
	}
}

func TestPrivateTURNCredentialExpiry(t *testing.T) {
	relay, host, viewer := scopedLoopbackTURN(t, turnAllocationLifetime)
	ice := relay.issue(time.Now().Add(time.Minute))
	_, first, err := allocateScopedForTest(t, ice, turnLoopback, host)
	if err != nil {
		t.Fatal(err)
	}
	secondClient, second, err := allocateScopedForTest(t, ice, turnLoopback, viewer)
	if err != nil {
		t.Fatal(err)
	}
	if err := secondClient.CreatePermission(first.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	expectTURNPacket(t, first, second, "before expiry")
	relay.mu.Lock()
	credential := relay.creds[ice.Username]
	credential.expires = time.Now().Add(-time.Second)
	relay.creds[ice.Username] = credential
	relay.mu.Unlock()
	if _, err := first.WriteTo([]byte("after expiry"), second.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	expectNoPacket(t, second)
	if _, conn, err := allocateScopedForTest(t, ice, turnLoopback, host); conn != nil || err == nil {
		t.Fatal("private TURN accepted an expired credential")
	}
}

func TestPrivateTURNRefreshAndShutdown(t *testing.T) {
	const allocationLifetime = 2 * time.Second
	relay, host, viewer := scopedLoopbackTURN(t, allocationLifetime)
	ice := relay.issue(time.Now().Add(time.Minute))
	_, first, err := allocateScopedForTest(t, ice, turnLoopback, host)
	if err != nil {
		t.Fatal(err)
	}
	secondClient, second, err := allocateScopedForTest(t, ice, turnLoopback, viewer)
	if err != nil {
		t.Fatal(err)
	}
	if err := secondClient.CreatePermission(first.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	// Pion's normal client refresh must keep both allocations alive past their initial lifetime.
	time.Sleep(allocationLifetime)
	expectTURNPacket(t, first, second, "after allocation refresh")

	deallocated := make(chan struct{})
	go func() {
		_ = first.Close()
		close(deallocated)
	}()
	closeTURNWithin(t, relay)
	select {
	case <-deallocated:
	case <-time.After(2 * time.Second):
		t.Fatal("TURN client teardown did not finish")
	}
	relay.mu.Lock()
	ports, credentials := len(relay.ports), len(relay.creds)
	relay.mu.Unlock()
	if ports != 0 || credentials != 0 {
		t.Fatal("TURN shutdown retained sockets or credentials")
	}
}
