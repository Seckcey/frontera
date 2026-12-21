package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAdditionalDeviceConfiguration(t *testing.T) {
	raw := string(marshalValidConfig([3]string{"127.0.0.1:24101", "127.0.0.1:24102", "127.0.0.1:24103"}, "/test/broker.secret"))
	decode := func(devices string) (gatewayConfig, error) {
		return decodeGatewayConfig([]byte(`{"additional_devices":`+devices+","+raw[1:]), "/test/gateway.json")
	}
	valid := `[{"agent_id":304,"client_id":203},{"client_id":202,"agent_id":305}]`
	cfg, err := decode(valid)
	if err != nil || len(cfg.additionalDevices) != 2 || cfg.additionalDevices[0].TenantID != 101 ||
		cfg.additionalDevices[0].ClientID != 203 || cfg.additionalDevices[1].AgentID != 305 {
		t.Fatal("fleet decode", err)
	}
	for _, bad := range []string{
		"null", "{}", "[1]", "[{}]", `[],"additional_devices":[]`,
		`[{"agent_id":303,"client_id":204}]`, `[{"agent_id":304,"client_id":0}]`,
		`[{"agent_id":304,"client_id":203,"staff_user_id":405}]`,
		`[{"agent_id":304,"client_id":203,"tenant_id":101}]`,
		`[{"agent_id":304,"client_id":203,"agent_id":305}]`,
		strings.Replace(valid, "305", "304", 1), strings.Replace(valid, "305", "3.05e2", 1),
	} {
		if _, err := decode(bad); err == nil {
			t.Fatal("invalid fleet accepted", bad)
		}
	}
	if _, err := decodeGatewayConfig([]byte(strings.Replace(raw, `"tenant_id":101,`, `"additional_devices":[],`, 1)), "/test/gateway.json"); err == nil {
		t.Fatal("missing primary tenant")
	}
}

func TestDynamicFleetConfiguration(t *testing.T) {
	raw := string(marshalValidConfig([3]string{"127.0.0.1:24101", "127.0.0.1:24102", "127.0.0.1:24103"}, "/test/broker.secret"))
	decode := func(extra string) (gatewayConfig, error) {
		return decodeGatewayConfig([]byte(`{"dynamic_fleet":`+extra+","+raw[1:]), "/test/gateway.json")
	}
	if cfg, err := decode("true"); err != nil || !cfg.dynamicFleet {
		t.Fatal("explicit fleet mode", err)
	}
	for _, bad := range []string{`"true"`, "1", "null", `true,"dynamic_fleet":false`, `true,"additional_devices":[{"agent_id":304,"client_id":203}]`} {
		if _, err := decode(bad); err == nil {
			t.Fatal("invalid fleet setting", bad)
		}
	}
}

type capacityHandler struct {
	http.Handler
	available bool
}

func (h *capacityHandler) Ready() bool { return h.available }

func TestFleetReadiness(t *testing.T) {
	var draining atomic.Bool
	capacity := &capacityHandler{Handler: http.NotFoundHandler()}
	admin := newAdminHandler(capacity, &draining)
	for _, tc := range []struct {
		available, drain bool
		want             int
	}{{false, false, 503}, {true, false, 200}, {true, true, 503}} {
		capacity.available = tc.available
		draining.Store(tc.drain)
		r := httptest.NewRequest("GET", "/readyz", nil)
		r.RemoteAddr = "127.0.0.1:12345"
		w := httptest.NewRecorder()
		admin.ServeHTTP(w, r)
		if w.Code != tc.want || (tc.want == 503 && w.Body.Len() != 0) {
			t.Fatalf("ready %d", w.Code)
		}
	}
}
