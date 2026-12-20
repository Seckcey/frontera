package tunnel

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Loopback NAT for the line fixture. Only the gateway's ports are signalled.
// The host socket is registered on the child's private pipe, the browser
// socket by its local STUN binding request. Neither endpoint sees its peer's
// real port. No SDP, credentials, packet contents or addresses in the report.
type lineEvidence struct {
	Packets          [2]packetCounts
	Reordered        [2]uint64
	Pre              [2]uint64
	Stun, Wrong, Cut int
	Ports            [2]int
}
type liveLine struct {
	sockets [3]*net.UDPConn
	host    atomic.Int32
	binds   atomic.Int32
	limit   int32
	report  lineEvidence
	stop    chan struct{}
	once    sync.Once
	group   sync.WaitGroup
}

func (l *liveLine) port(i int) int { return l.sockets[i].LocalAddr().(*net.UDPAddr).Port }
func (l *liveLine) bind(s string) {
	var p int32
	if _, err := fmt.Sscanf(s, "line-bind %d", &p); err != nil || p < 49152 || p > 65535 || l.binds.Add(1) > l.limit {
		l.host.Store(-1)
		return
	}
	l.host.Store(p)
}
func (l *liveLine) close() {
	l.once.Do(func() {
		close(l.stop)
		for _, s := range l.sockets {
			if s != nil {
				_ = s.Close()
			}
		}
		l.group.Wait()
	})
}
func loopPort(p int) *net.UDPAddr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p} }
func (r *lineRun) openUDP(t *testing.T) {
	t.Helper()
	if r.Payload != PayloadConsoleV3 {
		t.Fatal("UDP line requires a v3 session")
	}
	d, err := newDatagramLine(r, datagramFaults{})
	if err != nil {
		t.Fatal(err)
	}
	l := &liveLine{stop: make(chan struct{}), limit: 1}
	if r.RestoreAt != 0 {
		l.limit = 2
	}
	r.udp = l
	t.Cleanup(l.close)
	for i := range l.sockets {
		l.sockets[i], err = net.ListenUDP("udp4", loopPort(0))
		if err != nil || l.port(i) < 49152 {
			t.Fatal("no ephemeral loopback port", err)
		}
	}
	l.report.Ports = [2]int{l.port(0), l.port(1)}
	type arrival struct {
		side, port int
		data       []byte
	}
	in := make(chan arrival, 512)
	for i, s := range l.sockets {
		l.group.Add(1)
		go func() {
			defer l.group.Done()
			var buf [65536]byte
			for {
				n, src, err := s.ReadFromUDP(buf[:])
				if err != nil {
					return
				}
				if !src.IP.Equal(loopPort(0).IP) {
					continue
				}
				select {
				case in <- arrival{i, src.Port, append([]byte(nil), buf[:n]...)}:
				case <-l.stop:
					return
				}
			}
		}()
	}
	l.group.Add(1)
	go func() {
		defer l.group.Done()
		defer func() { l.report.Packets = d.counts }()
		viewer := 0
		var registered int32
		var highest [2]uint64
		send := func(dir int, b []byte) {
			p := viewer
			if dir == 1 {
				p = int(l.host.Load())
			}
			if p <= 0 {
				l.report.Wrong++
				return
			}
			if _, err := l.sockets[dir].WriteToUDP(b, loopPort(p)); err != nil {
				l.report.Wrong++
			}
		}
		timer := time.NewTimer(time.Hour)
		defer timer.Stop()
		for {
			for _, p := range d.drain(time.Now()) {
				if p.Order < highest[p.Direction] {
					l.report.Reordered[p.Direction]++
				}
				highest[p.Direction] = max(highest[p.Direction], p.Order)
				send(p.Direction, p.Data)
			}
			var wake <-chan time.Time
			if len(d.waiting) > 0 {
				timer.Reset(time.Until(d.waiting[0].At))
				wake = timer.C
			}
			select {
			case <-l.stop:
				return
			case <-wake:
				continue
			case a := <-in:
				if a.side == 2 {
					// Reply only to a loopback Binding Request. Advertise the mapped
					// port on the peer side of the NAT, never the actual browser port.
					attempt := l.binds.Load()
					if len(a.data) < 20 || binary.BigEndian.Uint16(a.data) != 1 || binary.BigEndian.Uint32(a.data[4:]) != 0x2112a442 ||
						(attempt == registered && viewer != 0 && viewer != a.port) || attempt > l.limit {
						l.report.Wrong++
						continue
					}
					viewer = a.port
					registered = attempt
					l.report.Stun++
					var out [32]byte
					copy(out[:], []byte{1, 1, 0, 12})
					copy(out[4:], a.data[4:20])
					copy(out[20:], []byte{0, 32, 0, 8, 0, 1})
					binary.BigEndian.PutUint16(out[26:], uint16(l.port(1))^0x2112)
					binary.BigEndian.PutUint32(out[28:], 0x7f000001^0x2112a442)
					if _, err := l.sockets[2].WriteToUDP(out[:], loopPort(viewer)); err != nil {
						l.report.Wrong++
					}
					continue
				}
				dir := 1 - a.side
				if (dir == 1 && a.port != viewer) || (dir == 0 && a.port != int(l.host.Load())) {
					l.report.Wrong++
					continue
				}
				r.mu.Lock()
				start := r.start
				r.mu.Unlock()
				now := time.Now()
				elapsed := now.Sub(start).Milliseconds()
				if start.IsZero() || elapsed < 0 || elapsed >= r.Duration {
					if start.IsZero() || elapsed < 0 {
						l.report.Pre[dir]++
					}
					send(dir, a.data)
					continue
				}
				if r.CutAt > 0 && elapsed >= r.CutAt && (r.RestoreAt == 0 || elapsed < r.RestoreAt) {
					l.report.Cut++
					continue
				}
				// The encrypted datagrams include consent, reliable SCTP and data.
				// Leave picture expiry to the actual partially reliable channel.
				if d.send(now, dir, a.data, time.Minute) != nil {
					l.report.Wrong++
				}
			}
		}
	}()
}
