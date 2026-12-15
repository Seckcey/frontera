//go:build linux

package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"path/filepath"
	"testing"
)

func TestCheckOnlyDoesNotCallListen(t *testing.T) {
	requireNonRoot(t)
	dir := cleanTempDir(t)
	secretPath := filepath.Join(dir, "broker.secret")
	configPath := filepath.Join(dir, "gateway.json")
	addresses := [3]string{"127.0.0.1:45101", "127.0.0.1:45102", "127.0.0.1:45103"}
	writeOwnerFile(t, secretPath, 0o600, []byte(testBrokerSecret))
	writeOwnerFile(t, configPath, 0o600, marshalValidConfig(addresses, secretPath))

	var stderr bytes.Buffer
	code := runWithEnv(context.Background(), []string{"-config", configPath}, &stderr, gatewayEnv{
		listen: func(network, address string) (net.Listener, error) {
			t.Errorf("check-only mode called listen(%q, %q)", network, address)
			return nil, fmt.Errorf("unexpected listener in check-only mode")
		},
	})
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("check-only mode returned status %d and stderr %q", code, stderr.String())
	}
}
