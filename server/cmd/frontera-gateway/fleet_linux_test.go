package main

import (
	"strings"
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
