package main

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/pion/logging"
	"github.com/pion/turn/v5"
)

const turnRealm = "frontera-local.invalid"

var (
	turnLoopback        = net.IPv4(127, 0, 0, 1)
	errRelayUnavailable = errors.New("local relay allocation unavailable")
)

type relayCredential struct {
	key     []byte
	expires time.Time
}

type testRelay struct {
	server *turn.Server
	url    string
	mu     sync.Mutex
	creds  map[string]relayCredential
	ports  map[int]*relayPacketConn
}

func startTestRelay() (*testRelay, error) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: turnLoopback})
	if err != nil {
		return nil, err
	}
	relay := &testRelay{
		url:   "turn:" + listener.LocalAddr().String() + "?transport=udp",
		creds: make(map[string]relayCredential),
		ports: make(map[int]*relayPacketConn),
	}
	relay.server, err = turn.NewServer(turn.ServerConfig{
		Realm: turnRealm, AuthHandler: relay.authenticate, AllocationLifetime: 2 * time.Minute,
		LoggerFactory: &logging.DefaultLoggerFactory{Writer: io.Discard, DefaultLogLevel: logging.LogLevelDisabled},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: listener, RelayAddressGenerator: relay,
			PermissionHandler: func(clientAddr net.Addr, peerIP net.IP) bool {
				return relayPort(clientAddr) != 0 && peerIP.Equal(turnLoopback)
			},
		}},
	})
	if err != nil {
		_ = listener.Close()
		return nil, err
	}
	return relay, nil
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
	if request.Realm != turnRealm || relayPort(request.SrcAddr) == 0 {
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

func (r *testRelay) revoke(username string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.creds, username)
	for port, conn := range r.ports {
		if conn.username == username {
			delete(r.ports, port)
			_ = conn.UDPConn.Close()
		}
	}
}

func (r *testRelay) close() {
	r.mu.Lock()
	clear(r.creds)
	for port, conn := range r.ports {
		delete(r.ports, port)
		_ = conn.UDPConn.Close()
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
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: turnLoopback})
	if err != nil {
		return nil, nil, err
	}
	address := conn.LocalAddr().(*net.UDPAddr)
	scoped := &relayPacketConn{UDPConn: conn, relay: r, username: config.UserID, port: address.Port}
	r.ports[scoped.port] = scoped
	return scoped, address, nil
}

func (*testRelay) AllocateListener(turn.AllocateListenerConfig) (net.Listener, net.Addr, error) {
	return nil, nil, errRelayUnavailable
}

func (*testRelay) AllocateConn(turn.AllocateConnConfig) (net.Conn, error) {
	return nil, errRelayUnavailable
}

func relayPort(address net.Addr) int {
	if udp, ok := address.(*net.UDPAddr); ok && udp.IP.Equal(turnLoopback) && udp.Zone == "" {
		return udp.Port
	}
	return 0
}

type relayPacketConn struct {
	*net.UDPConn
	relay    *testRelay
	username string
	port     int
}

// TURN permissions alone identify an IP, so filter both packet directions by
// live allocation port and session to keep other loopback services unreachable.
func (p *relayPacketConn) permits(address net.Addr) bool {
	peer := p.relay.ports[relayPort(address)]
	return peer != nil && peer != p && peer.username == p.username && p.relay.ports[p.port] == p &&
		time.Now().Before(p.relay.creds[p.username].expires)
}

func (p *relayPacketConn) ReadFrom(payload []byte) (int, net.Addr, error) {
	for {
		size, source, err := p.UDPConn.ReadFrom(payload)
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
	return p.UDPConn.WriteTo(payload, address)
}

func (p *relayPacketConn) Close() error {
	p.relay.mu.Lock()
	defer p.relay.mu.Unlock()
	if p.relay.ports[p.port] != p {
		return nil
	}
	delete(p.relay.ports, p.port)
	return p.UDPConn.Close()
}
