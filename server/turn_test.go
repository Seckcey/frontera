package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/turn/v5"
)

func allocateForTest(t *testing.T, ice iceServer) (*turn.Client, net.PacketConn, error) {
	t.Helper()
	return allocateScopedForTest(t, ice, turnLoopback, turnLoopback)
}

func loopbackTURNEndpoint(t *testing.T, raw string, expectedIP netip.Addr) netip.AddrPort {
	t.Helper()
	text := strings.TrimSuffix(strings.TrimPrefix(raw, "turn:"), "?transport=udp")
	address, err := netip.ParseAddrPort(text)
	if err != nil || raw != "turn:"+address.String()+"?transport=udp" ||
		!address.Addr().Is4() || !address.Addr().IsLoopback() || address.Addr() != expectedIP || address.Port() < 1024 {
		t.Fatal("test TURN address was not the expected numeric loopback UDP endpoint")
	}
	return address
}

func allocateScopedForTest(t *testing.T, ice iceServer, relayIP, sourceIP netip.Addr) (*turn.Client, net.PacketConn, error) {
	t.Helper()
	addr := loopbackTURNEndpoint(t, ice.URLs[0], relayIP)
	socket := loopbackUDPSocket(t, sourceIP)
	client, err := turn.NewClient(&turn.ClientConfig{
		TURNServerAddr: addr.String(), Username: ice.Username, Password: ice.Credential, Realm: turnRealm, Conn: socket,
		LoggerFactory: &logging.DefaultLoggerFactory{Writer: io.Discard, DefaultLogLevel: logging.LogLevelDisabled},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	if err := client.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := client.AllocateWithContext(ctx)
	if conn != nil {
		t.Cleanup(func() { _ = conn.Close() })
		if relayPort(conn.LocalAddr(), relayIP) < 1024 {
			t.Fatal("TURN allocation did not use the scoped relay IP and an unprivileged port")
		}
	}
	return client, conn, err
}

func loopbackUDPSocket(t *testing.T, ip netip.Addr) *net.UDPConn {
	t.Helper()
	if !ip.Is4() || !ip.IsLoopback() {
		t.Fatal("test socket must bind to IPv4 loopback")
	}
	socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	return socket
}

func expectNoPacket(t *testing.T, conn net.PacketConn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var data [64]byte
	_, _, err := conn.ReadFrom(data[:])
	var networkErr net.Error
	if !errors.As(err, &networkErr) || !networkErr.Timeout() {
		t.Fatalf("expected a dropped UDP datagram, got %v", err)
	}
}

func TestLocalTURNIsolationAndRevocation(t *testing.T) {
	for _, scenario := range []struct{ command, reason string }{
		{command: "stop", reason: "viewer_stopped"},
		{command: "interrupt", reason: "interrupted"},
	} {
		t.Run(scenario.command, func(t *testing.T) {
			testLocalTURNIsolationAndRevocation(t, scenario.command, scenario.reason)
		})
	}
}

func testLocalTURNIsolationAndRevocation(t *testing.T, command, reason string) {
	relay, err := startTestRelay()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(relay.close)
	h := newLab(t, false, nil, relay)
	invite := h.invite(t, `{"relay":true}`)
	if !invite.Relay || len(invite.ICEServers) != 1 {
		t.Fatal("relay invitation lacked its test ICE server")
	}
	host, viewer := h.pair(t, invite)
	ice := invite.ICEServers[0]
	bad := ice
	bad.Credential = "wrong-synthetic-password"
	if _, conn, err := allocateForTest(t, bad); conn != nil || err == nil {
		t.Fatal("TURN accepted an invalid credential")
	}
	_, first, err := allocateForTest(t, ice)
	if err != nil {
		t.Fatal(err)
	}
	secondClient, second, err := allocateForTest(t, ice)
	if err != nil {
		t.Fatal(err)
	}
	if err := secondClient.CreatePermission(first.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if _, err := first.WriteTo([]byte("same session"), second.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err := second.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var data [64]byte
	size, from, err := second.ReadFrom(data[:])
	if err != nil || string(data[:size]) != "same session" || from.String() != first.LocalAddr().String() {
		t.Fatalf("authorized TURN allocation did not carry UDP: %v", err)
	}

	localService := loopbackUDPSocket(t, turnLoopback)
	if _, err := first.WriteTo([]byte("must be dropped"), localService.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	expectNoPacket(t, localService)
	if _, err := localService.WriteTo([]byte("unauthorized inbound"), second.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	expectNoPacket(t, second)

	other := h.invite(t, `{"relay":true}`)
	if other.ICEServers[0].Username == ice.Username || other.ICEServers[0].Credential == ice.Credential {
		t.Fatal("TURN credentials were reused across sessions")
	}
	otherClient, otherPeer, err := allocateForTest(t, other.ICEServers[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := otherClient.CreatePermission(first.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if _, err := first.WriteTo([]byte("wrong session"), otherPeer.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	expectNoPacket(t, otherPeer)

	send(t, viewer, map[string]string{"type": command})
	receive(t, host, "stop")
	receive(t, viewer, "stop")
	if _, conn, err := allocateForTest(t, ice); conn != nil || err == nil {
		t.Fatal("TURN accepted a revoked credential")
	}
	relay.mu.Lock()
	firstPort := relay.ports[relayPort(first.LocalAddr(), turnLoopback)]
	secondPort := relay.ports[relayPort(second.LocalAddr(), turnLoopback)]
	relay.mu.Unlock()
	if firstPort != nil || secondPort != nil {
		t.Fatal("TURN retained a revoked session's relay ports")
	}
	send(t, host, map[string]string{"type": "stopped"})
	verifyEnded(t, host, true, reason)
	verifyEnded(t, viewer, true, reason)
}
