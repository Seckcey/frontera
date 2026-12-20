package managed

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// One protected MSP tenant per gateway. The existing static profile is still
// the default. Only private, authenticated registration can create state.
const (
	fleetDevices             = 2048
	fleetSessions            = 10
	fleetHandshakes          = 64
	fleetHandshakesPerSource = 8
	fleetIdleInterval        = 60 * time.Second
	fleetOnlineLifetime      = 150 * time.Second
)

type DynamicFleet struct {
	http.Handler
	mu         sync.Mutex
	devices    map[int64]*fleetDevice
	cfg        StaffTunnelConfig
	now        func() time.Time
	mono       func() time.Duration
	stopping   chan struct{}
	done       chan struct{}
	handshakes map[netip.Addr]int
	pending    int
}

type fleetDevice struct {
	*StaffTunnelHandler
	refs int // under fleet.mu, no eviction while an exchange is in progress
}

func NewDynamicFleet(cfg StaffTunnelConfig) (*DynamicFleet, error) {
	return newDynamicFleet(cfg, time.Now, nil)
}

func newDynamicFleet(cfg StaffTunnelConfig, clock func() time.Time, mono func() time.Duration) (*DynamicFleet, error) {
	cfg.slots = make(chan struct{}, fleetSessions)
	// Also validate the protected endpoints, relay and authority in check-only mode.
	probe, err := newStaffTunnelHandler(cfg, clock, mono)
	if err != nil {
		return nil, err
	}
	if err = probe.Shutdown(context.Background()); err != nil {
		return nil, err
	}
	f := &DynamicFleet{devices: make(map[int64]*fleetDevice), cfg: cfg, now: clock, mono: mono,
		stopping: make(chan struct{}), done: make(chan struct{}), handshakes: make(map[netip.Addr]int)}
	f.Handler, err = staffTunnelHTTP(cfg.Secret, f.route)
	if err != nil {
		return nil, err
	}
	go f.sweep()
	return f, nil
}

func (f *DynamicFleet) route(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
	dest := req.enrollment.Destination
	unavailable := staffTunnelResponse{State: staffTunnelUnavailableState}
	if dest.TenantID != f.cfg.Scope.Destination.TenantID {
		return unavailable
	}
	f.mu.Lock()
	select {
	case <-f.stopping:
		f.mu.Unlock()
		return unavailable
	default:
	}
	if req.op == "revoke" {
		var work []func()
		for _, d := range f.devices {
			target := d.scope.Destination
			if (dest.ClientID == 0 || target.ClientID == dest.ClientID) && (dest.AgentID == 0 || target.AgentID == dest.AgentID) {
				work = append(work, d.revoke())
			}
		}
		f.mu.Unlock()
		for _, retire := range work {
			retire()
		}
		// Acknowledges withdrawal only. Signed Stop receipts remain separate.
		return staffTunnelResponse{State: "revoked"}
	}
	d := f.devices[dest.AgentID]
	if d == nil && req.op == "registration_open" && len(f.devices) < fleetDevices {
		cfg := f.cfg
		cfg.Scope.Destination = dest
		h, err := newStaffTunnelHandler(cfg, f.now, f.mono)
		if err == nil {
			d = &fleetDevice{StaffTunnelHandler: h}
			f.devices[dest.AgentID] = d
		}
	}
	if d == nil {
		f.mu.Unlock()
		if req.op == "registration_status" {
			return staffTunnelLeaseResponse(req, "expired", req.lease)
		}
		if req.op == "status" {
			return staffTunnelResponse{State: "waiting"}
		}
		return unavailable
	}
	if d.scope.Destination != dest {
		f.mu.Unlock()
		return unavailable
	}
	d.refs++
	f.mu.Unlock()
	defer func() { f.mu.Lock(); d.refs--; f.mu.Unlock() }()
	return d.apply(ctx, req)
}

// Remove both admission and the attempt before releasing the routing lock.
// Never wait for a peer while holding either lock.
func (h *StaffTunnelHandler) revoke() func() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closeWakeLocked()
	if h.online != nil {
		h.retiredLease = h.online.staffTunnelAdmission
	}
	if h.pendingLease != nil {
		h.retiredLease = h.pendingLease.staffTunnelAdmission
	}
	h.online, h.pendingLease = nil, nil
	work := h.detachAttemptLocked(h.now(), true)
	return func() { h.runRetireWork(work) }
}

// A single timer for the fleet. Only active attempts need a fast sweep.
func (f *DynamicFleet) sweep() {
	defer close(f.done)
	tick := time.NewTicker(staffTunnelSweepInterval)
	defer tick.Stop()
	n := 0
	for {
		select {
		case <-f.stopping:
			return
		case <-tick.C:
			n++
			if n%10 == 0 || len(f.cfg.slots) != 0 {
				f.sweepOnce(n%10 == 0)
			}
		}
	}
}

func (f *DynamicFleet) sweepOnce(all bool) {
	f.mu.Lock()
	var check, retire []*fleetDevice
	for id, d := range f.devices {
		d.mu.Lock()
		active := d.attempt != nil
		empty := !active && d.online == nil && d.pendingLease == nil && d.receipt == nil && !d.registrationSettlingLocked() && !d.now().Before(d.lockedUntil)
		d.mu.Unlock()
		if all && empty && d.refs == 0 {
			delete(f.devices, id)
			retire = append(retire, d)
		} else if all || active {
			check = append(check, d)
		}
	}
	f.mu.Unlock()
	for _, d := range check {
		d.syncAndExpire()
	}
	for _, d := range retire {
		_ = d.Shutdown(context.Background())
	}
}

func (f *DynamicFleet) Ready() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	select {
	case <-f.stopping:
		return false
	default:
		// Capacity limits admission, not readiness of an in-use gateway.
		return true
	}
}

func (f *DynamicFleet) Shutdown(ctx context.Context) error {
	f.mu.Lock()
	select {
	case <-f.stopping:
	default:
		close(f.stopping)
	}
	f.mu.Unlock()
	<-f.done
	results := make(chan error, len(f.devices))
	for _, d := range f.devices {
		go func() { results <- d.Shutdown(ctx) }()
	}
	var err error
	for range f.devices {
		err = errors.Join(err, <-results)
	}
	return err
}
