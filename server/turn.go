package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"github.com/pion/logging"
	"github.com/pion/turn/v5"
)

const (
	turnRealm              = "frontera-local.invalid"
	turnAllocationLifetime = 2 * time.Minute
)

var (
	turnLoopback        = netip.MustParseAddr("127.0.0.1")
	tailscaleIPv4Range  = netip.MustParsePrefix("100.64.0.0/10")
	errRelayUnavailable = errors.New("relay allocation unavailable")
)

type relayCredential struct {
	key     []byte
	expires time.Time
}

type testRelay struct {
	server *turn.Server
	url    string

	bindIP   netip.Addr
	hostIP   netip.Addr
	viewerIP netip.Addr

	mu    sync.Mutex
	creds map[string]relayCredential
	ports map[int]*relayPacketConn
}

func startTestRelay() (*testRelay, error) {
	return startScopedRelay(turnLoopback, turnLoopback, turnLoopback, turnAllocationLifetime)
}

func startPrivateRelay(relayIP, hostIP, viewerIP netip.Addr) (*testRelay, error) {
	if err := validatePrivateRelayAddresses(relayIP, hostIP, viewerIP); err != nil {
		return nil, err
	}
	if err := requireLocalTailscaleIP(relayIP); err != nil {
		return nil, err
	}
	return startScopedRelay(relayIP, hostIP, viewerIP, turnAllocationLifetime)
}

func isTailscaleIPv4(ip netip.Addr) bool {
	return ip.Is4() && tailscaleIPv4Range.Contains(ip)
}

func validatePrivateRelayAddresses(relayIP, hostIP, viewerIP netip.Addr) error {
	if !isTailscaleIPv4(relayIP) || !isTailscaleIPv4(hostIP) || !isTailscaleIPv4(viewerIP) {
		return errors.New("private TURN requires IPv4 addresses in 100.64.0.0/10")
	}
	if relayIP == hostIP || relayIP == viewerIP {
		return errors.New("private TURN requires a relay IP distinct from both client IPs")
	}
	return nil
}

func requireLocalTailscaleIP(ip netip.Addr) error {
	var name string
	switch runtime.GOOS {
	case "linux":
		name = "tailscale0"
	case "windows":
		name = "Tailscale"
	default:
		return errors.New("private TURN requires a supported local Tailscale adapter")
	}
	adapter, err := net.InterfaceByName(name)
	if err != nil {
		return fmt.Errorf("find local Tailscale adapter %s: %w", name, err)
	}
	if adapter.Flags&net.FlagUp == 0 || adapter.Flags&net.FlagLoopback != 0 {
		return fmt.Errorf("local Tailscale adapter %s must be up", name)
	}
	addresses, err := adapter.Addrs()
	if err != nil {
		return fmt.Errorf("read local Tailscale adapter %s addresses: %w", name, err)
	}
	for _, address := range addresses {
		if subnet, ok := address.(*net.IPNet); ok && subnet.IP.Equal(ip.AsSlice()) {
			return nil
		}
	}
	return fmt.Errorf("private TURN relay IP must be assigned to local Tailscale adapter %s", name)
}

func listenRelayUDP(ip netip.Addr) (*net.UDPConn, error) {
	if !ip.Is4() || ip.IsUnspecified() {
		return nil, errRelayUnavailable
	}
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	if err != nil {
		return nil, err
	}
	if conn.LocalAddr().(*net.UDPAddr).Port < 1024 {
		_ = conn.Close()
		return nil, errRelayUnavailable
	}
	return conn, nil
}

func startScopedRelay(bindIP, hostIP, viewerIP netip.Addr, allocationLifetime time.Duration) (*testRelay, error) {
	listener, err := listenRelayUDP(bindIP)
	if err != nil {
		return nil, err
	}
	relay := &testRelay{
		url:      "turn:" + listener.LocalAddr().String() + "?transport=udp",
		bindIP:   bindIP,
		hostIP:   hostIP,
		viewerIP: viewerIP,
		creds:    make(map[string]relayCredential),
		ports:    make(map[int]*relayPacketConn),
	}
	relay.server, err = turn.NewServer(turn.ServerConfig{
		Realm: turnRealm, AuthHandler: relay.authenticate, AllocationLifetime: allocationLifetime,
		LoggerFactory: &logging.DefaultLoggerFactory{Writer: io.Discard, DefaultLogLevel: logging.LogLevelDisabled},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn:            &relayListenerConn{relaySocket: relaySocket{socket: listener}, relay: relay},
			RelayAddressGenerator: relay,
			PermissionHandler: func(clientAddr net.Addr, peerIP net.IP) bool {
				return relay.allowsClient(clientAddr) && peerIP.Equal(bindIP.AsSlice())
			},
		}},
	})
	if err != nil {
		_ = listener.Close()
		return nil, err
	}
	return relay, nil
}

func (r *testRelay) allowsClient(address net.Addr) bool {
	udp, ok := address.(*net.UDPAddr)
	if !ok || udp == nil || udp.Zone != "" || udp.Port < 1 || udp.Port > 65535 {
		return false
	}
	ip := udp.AddrPort().Addr().Unmap()
	return ip.Is4() && (ip == r.hostIP || ip == r.viewerIP)
}

func (r *testRelay) issue(expiry time.Time) iceServer {
	username, password := randomToken(18), randomToken(32)
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.creds[username].key != nil {
		username = randomToken(18)
	}
	r.creds[username] = relayCredential{key: turn.GenerateAuthKey(username, turnRealm, password), expires: expiry}
	return iceServer{URLs: []string{r.url}, Username: username, Credential: password}
}

func (r *testRelay) authenticate(request *turn.RequestAttributes) (string, []byte, bool) {
	if request.Realm != turnRealm || !r.allowsClient(request.SrcAddr) {
		return "", nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	credential := r.creds[request.Username]
	if !time.Now().Before(credential.expires) {
		return "", nil, false
	}
	return request.Username, credential.key, true
}

func (r *testRelay) extendManagedCredential(username string, deadline time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	credential := r.creds[username]
	if !now.Before(credential.expires) || !now.Before(deadline) {
		return false
	}
	credential.expires = deadline
	r.creds[username] = credential
	return true
}

func (r *testRelay) revoke(username string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.creds, username)
	for _, conn := range r.ports {
		if conn.username == username {
			_ = conn.closeLocked()
		}
	}
}

func (r *testRelay) close() {
	r.mu.Lock()
	clear(r.creds)
	for _, conn := range r.ports {
		_ = conn.closeLocked()
	}
	r.mu.Unlock()
	_ = r.server.Close()
}

func (r *testRelay) Validate() error { return nil }

func (r *testRelay) AllocatePacketConn(config turn.AllocateListenerConfig) (net.PacketConn, net.Addr, error) {
	if config.Network != "udp4" || config.Realm != turnRealm || config.RequestedPort != 0 {
		return nil, nil, errRelayUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.ports) >= 96 || !time.Now().Before(r.creds[config.UserID].expires) {
		return nil, nil, errRelayUnavailable
	}
	count := 0
	for _, conn := range r.ports {
		if conn.username == config.UserID {
			count++
		}
	}
	if count >= 8 {
		return nil, nil, errRelayUnavailable
	}
	conn, err := listenRelayUDP(r.bindIP)
	if err != nil {
		return nil, nil, err
	}
	address := conn.LocalAddr().(*net.UDPAddr)
	scoped := &relayPacketConn{
		relaySocket: relaySocket{socket: conn},
		relay:       r,
		username:    config.UserID,
		port:        address.Port,
	}
	r.ports[scoped.port] = scoped
	return scoped, address, nil
}

func (*testRelay) AllocateListener(turn.AllocateListenerConfig) (net.Listener, net.Addr, error) {
	return nil, nil, errRelayUnavailable
}

func (*testRelay) AllocateConn(turn.AllocateConnConfig) (net.Conn, error) {
	return nil, errRelayUnavailable
}

func relayPort(address net.Addr, ip netip.Addr) int {
	if udp, ok := address.(*net.UDPAddr); ok && udp != nil && udp.Zone == "" &&
		udp.Port > 0 && udp.Port <= 65535 && udp.IP.Equal(ip.AsSlice()) {
		return udp.Port
	}
	return 0
}

// Expose the PacketConn methods used by TURN without exposing the raw UDP I/O methods.
type relaySocket struct {
	socket *net.UDPConn
}

func (s relaySocket) LocalAddr() net.Addr { return s.socket.LocalAddr() }
func (s relaySocket) Close() error        { return s.socket.Close() }
func (s relaySocket) SetDeadline(t time.Time) error {
	return s.socket.SetDeadline(t)
}
func (s relaySocket) SetReadDeadline(t time.Time) error {
	return s.socket.SetReadDeadline(t)
}
func (s relaySocket) SetWriteDeadline(t time.Time) error {
	return s.socket.SetWriteDeadline(t)
}

type relayListenerConn struct {
	relaySocket
	relay *testRelay
}

func (p *relayListenerConn) ReadFrom(payload []byte) (int, net.Addr, error) {
	for {
		size, source, err := p.socket.ReadFrom(payload)
		if err != nil {
			return 0, nil, err
		}
		if p.relay.allowsClient(source) {
			return size, source, nil
		}
	}
}

func (p *relayListenerConn) WriteTo(payload []byte, address net.Addr) (int, error) {
	if !p.relay.allowsClient(address) {
		return len(payload), nil
	}
	return p.socket.WriteTo(payload, address)
}

type relayPacketConn struct {
	relaySocket
	relay    *testRelay
	username string
	port     int
}

// TURN permissions alone identify an IP, so filter both packet directions by
// live allocation port and session.
func (p *relayPacketConn) permits(address net.Addr) bool {
	peer := p.relay.ports[relayPort(address, p.relay.bindIP)]
	return peer != nil && peer != p && peer.username == p.username && p.relay.ports[p.port] == p &&
		time.Now().Before(p.relay.creds[p.username].expires)
}

func (p *relayPacketConn) ReadFrom(payload []byte) (int, net.Addr, error) {
	for {
		size, source, err := p.socket.ReadFrom(payload)
		if err != nil {
			return 0, nil, err
		}
		p.relay.mu.Lock()
		allowed := p.permits(source)
		p.relay.mu.Unlock()
		if allowed {
			return size, source, nil
		}
	}
}

func (p *relayPacketConn) WriteTo(payload []byte, address net.Addr) (int, error) {
	p.relay.mu.Lock()
	defer p.relay.mu.Unlock()
	if !p.permits(address) {
		return len(payload), nil
	}
	return p.socket.WriteTo(payload, address)
}

func (p *relayPacketConn) Close() error {
	p.relay.mu.Lock()
	defer p.relay.mu.Unlock()
	return p.closeLocked()
}

func (p *relayPacketConn) closeLocked() error {
	if p.relay.ports[p.port] != p {
		return nil
	}
	delete(p.relay.ports, p.port)
	return p.socket.Close()
}
