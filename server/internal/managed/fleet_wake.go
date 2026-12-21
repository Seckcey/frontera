package managed

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/netip"
	"time"

	"github.com/Seckcey/frontera/server/internal/tunnel"
	"github.com/coder/websocket"
)

// A wake is a hint to send a normal authenticated poll. No lease, identity,
// authorization or console report can be conveyed by this socket.
type fleetWake struct {
	demand    chan struct{}
	report    chan struct{}
	cancel    chan struct{}
	requested bool
}

func (w *fleetWake) requestLocked() {
	if w != nil && !w.requested {
		close(w.demand)
		w.requested = true
	}
}

func (h *StaffTunnelHandler) closeWakeLocked() {
	if h.wake != nil {
		close(h.wake.cancel)
		h.wake = nil
	}
}

func (h *StaffTunnelHandler) signalReportLocked() {
	if w := h.wake; w != nil && w.requested {
		close(w.report)
		h.wake = nil
	}
}

func (h *StaffTunnelHandler) wakeForStatus(ctx context.Context, req staffTunnelRequest) {
	if h.slots == nil {
		return
	}
	h.mu.Lock()
	w := h.wake
	if h.online == nil || !h.online.fleet || h.online.superseded || req.enrollment.Generation != h.online.enrollment.Generation || h.attempt != nil {
		h.mu.Unlock()
		return
	}
	now := h.now()
	h.online.demandUntil = now.Add(fleetIdleInterval)
	if w == nil {
		h.mu.Unlock()
		return
	}
	w.requestLocked()
	fresh := h.online.report.fresh(now)
	h.mu.Unlock()
	if !fresh {
		select {
		case <-w.report:
		case <-w.cancel:
		case <-ctx.Done():
		case <-time.After(900 * time.Millisecond):
		}
	}
}

func (f *DynamicFleet) subscribe(id int64, key []byte) (*fleetWake, func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := f.devices[id]
	if d == nil {
		return nil, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	launch := d.attempt != nil && d.attempt.phase == attemptPhaseLaunch && now.Before(d.attempt.ticket.ExpiresAt)
	if d.closed || d.online == nil || !d.online.fleet || d.online.superseded || !now.Before(d.online.expiresAt) ||
		(d.attempt != nil && !launch) || !d.online.payload.Console() {
		return nil, nil
	}
	want := sha256.Sum256([]byte("frontera-wake-v1\n" + hex.EncodeToString(d.online.lease[:])))
	if subtle.ConstantTimeCompare(want[:], key) != 1 {
		return nil, nil
	}
	w := &fleetWake{demand: make(chan struct{}), report: make(chan struct{}), cancel: make(chan struct{})}
	d.closeWakeLocked() // Only after checking the live lease and key.
	if launch || now.Before(d.online.demandUntil) || now.Before(d.online.prepareUntil) {
		w.requestLocked()
	}
	d.wake = w
	return w, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.wake == w {
			d.closeWakeLocked()
		}
	}
}

// The private loopback proxy rebuilds this one header from the edge IP
// after deleting all caller headers. An absent source counts only against the total.
func wakeSource(r *http.Request) (netip.Addr, bool) {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !peer.Addr().IsLoopback() {
		return netip.Addr{}, false
	}
	ips := r.Header.Values("X-Frontera-Wake-Source")
	if len(ips) == 0 {
		return netip.Addr{}, true
	}
	ip, err := netip.ParseAddr(ips[0])
	if len(ips) != 1 || err != nil || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	// Count a rotating IPv6 interface identifier against the same /64.
	// Unmap first so an IPv4 client has one bucket in either notation.
	ip = ip.Unmap()
	if ip.Is6() {
		ip = netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip, true
}

// Count only incomplete handshakes. A shared NAT may have many authenticated
// idle sockets. The source map can never grow past the global limit.
func (f *DynamicFleet) reserveWake(ip netip.Addr) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	select {
	case <-f.stopping:
		return false
	default:
	}
	if f.pending >= fleetHandshakes || f.handshakes[ip] >= fleetHandshakesPerSource {
		return false
	}
	f.pending++
	if ip.IsValid() {
		f.handshakes[ip]++
	}
	return true
}

func (f *DynamicFleet) releaseWake(ip netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending--
	if !ip.IsValid() {
		return
	}
	f.handshakes[ip]--
	if f.handshakes[ip] == 0 {
		delete(f.handshakes, ip)
	}
}

func (f *DynamicFleet) HostHandler(next http.Handler, host string) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL == nil || r.URL.Path != tunnel.PathWake {
			next.ServeHTTP(rw, r)
			return
		}
		if code := tunnel.ValidateWakeUpgrade(r, host, f.cfg.HostOrigin); code != 0 {
			rw.WriteHeader(code)
			return
		}
		ip, ok := wakeSource(r)
		if !ok {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		if !f.reserveWake(ip) {
			rw.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		conn, w, release := func() (*websocket.Conn, *fleetWake, func()) {
			defer f.releaseWake(ip)
			return f.acceptWake(rw, r)
		}()
		if w == nil {
			return
		}
		defer release()
		defer conn.CloseNow()
		ctx := conn.CloseRead(r.Context())
		msg := "idle"
		select {
		case <-ctx.Done():
			return
		case <-w.cancel:
			return
		case <-f.stopping:
			return
		case <-w.demand:
			msg = "poll"
		case <-time.After(fleetIdleInterval):
		}
		send, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if conn.Write(send, websocket.MessageText, []byte(msg)) == nil && msg == "poll" {
			// The client may close immediately. Keep the status waiter linked
			// until the independent portal poll arrives or its deadline passes.
			select {
			case <-w.report:
			case <-w.cancel:
			case <-f.stopping:
			case <-time.After(time.Second):
			}
		}
	})
}

func (f *DynamicFleet) acceptWake(rw http.ResponseWriter, r *http.Request) (*websocket.Conn, *fleetWake, func()) {
	// Exact origin was checked by ValidateWakeUpgrade before the handshake.
	conn, err := websocket.Accept(rw, r, &websocket.AcceptOptions{InsecureSkipVerify: true, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return nil, nil, nil
	}
	conn.SetReadLimit(40)
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	kind, b, err := conn.Read(ctx)
	if err == nil && kind == websocket.MessageBinary && len(b) == 40 {
		w, release := f.subscribe(int64(binary.BigEndian.Uint64(b[:8])), b[8:])
		if w != nil {
			return conn, w, release
		}
	}
	_ = conn.CloseNow()
	return nil, nil, nil
}
