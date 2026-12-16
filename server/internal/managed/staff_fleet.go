package managed

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// A fleet shares transport infrastructure. Every enrollment, lease, attempt,
// receipt and shutdown barrier stays in its own single-destination handler.
type StaffTunnelFleet struct {
	http.Handler
	devices map[Destination]*StaffTunnelHandler
}

const MaxAdditionalDevices = 63

func NewStaffTunnelFleet(cfg StaffTunnelConfig, additional []Destination) (*StaffTunnelFleet, error) {
	return newStaffTunnelFleet(cfg, additional, time.Now, nil)
}

func newStaffTunnelFleet(cfg StaffTunnelConfig, additional []Destination, clock func() time.Time, mono func() time.Duration) (*StaffTunnelFleet, error) {
	if len(additional) > MaxAdditionalDevices {
		return nil, errInvalidStaffTunnelScope
	}
	primary := cfg.Scope.Destination
	all := append([]Destination{primary}, additional...)
	seen := make(map[int64]bool, len(all))
	for _, d := range all {
		if !d.valid() || d.TenantID != primary.TenantID || seen[d.AgentID] {
			return nil, errInvalidStaffTunnelScope
		}
		seen[d.AgentID] = true
	}
	fleet := &StaffTunnelFleet{devices: make(map[Destination]*StaffTunnelHandler, len(all))}
	// Route only after the ordinary private adapter has authenticated and parsed the request.
	handler, err := staffTunnelHTTP(cfg.Secret, func(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
		if device := fleet.devices[req.enrollment.Destination]; device != nil {
			return device.apply(ctx, req)
		}
		return staffTunnelResponse{State: staffTunnelUnavailableState}
	})
	if err != nil {
		return nil, err
	}
	fleet.Handler = handler
	for _, d := range all {
		cfg.Scope.Destination = d
		device, err := newStaffTunnelHandler(cfg, clock, mono)
		if err != nil {
			_ = fleet.Shutdown(context.Background())
			return nil, err
		}
		fleet.devices[d] = device
	}
	return fleet, nil
}

func (fleet *StaffTunnelFleet) Shutdown(ctx context.Context) error {
	// Start every drain immediately so a busy device cannot consume another device's deadline.
	results := make(chan error, len(fleet.devices))
	for _, device := range fleet.devices {
		go func() { results <- device.Shutdown(ctx) }()
	}
	var result error
	for range fleet.devices {
		result = errors.Join(result, <-results)
	}
	return result
}
