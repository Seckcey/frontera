package managed

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"net/http"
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
	if w == nil || h.online == nil || h.online.superseded || req.enrollment.Generation != h.online.enrollment.Generation || h.attempt != nil {
		h.mu.Unlock()
		return
	}
	if !w.requested {
		close(w.demand)
		w.requested = true
	}
	fresh := h.online.report.fresh(h.now())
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
	if d.closed || d.online == nil || d.online.superseded || !d.now().Before(d.online.expiresAt) || d.wake != nil || d.attempt != nil || !d.online.payload.Console() {
		return nil, nil
	}
	want := sha256.Sum256([]byte("frontera-wake-v1\n" + hex.EncodeToString(d.online.lease[:])))
	if subtle.ConstantTimeCompare(want[:], key) != 1 {
		return nil, nil
	}
	w := &fleetWake{demand: make(chan struct{}), report: make(chan struct{}), cancel: make(chan struct{})}
	d.wake = w
	return w, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.wake == w {
			d.closeWakeLocked()
		}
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
		select {
		case f.handshakes <- struct{}{}:
		default:
			rw.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		conn, w, release := f.acceptWake(rw, r)
		<-f.handshakes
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
		case <-time.After(20 * time.Second):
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
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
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
