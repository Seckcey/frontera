//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/managed"
	"golang.org/x/sys/unix"
)

const testBrokerSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func requireNonRoot(t *testing.T) {
	t.Helper()
	if os.Getuid() <= 0 || os.Geteuid() <= 0 || os.Getuid() != os.Geteuid() {
		t.Fatal("staff gateway tests must run as a non-root user")
	}
}

func cleanTempDir(t *testing.T) string {
	t.Helper()
	raw := t.TempDir()
	resolved, err := filepath.EvalSymlinks(raw)
	if err != nil {
		t.Fatalf("eval temp dir symlinks: %v", err)
	}
	return resolved
}

func reserveLoopbackAddrs(t *testing.T, keepOpen ...int) ([3]string, []*net.TCPListener) {
	t.Helper()
	keep := make(map[int]bool, len(keepOpen))
	for _, idx := range keepOpen {
		keep[idx] = true
	}
	var (
		addrs [3]string
		lns   [3]*net.TCPListener
		held  []*net.TCPListener
	)
	for i := range 3 {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			for j := range i {
				_ = lns[j].Close()
			}
			t.Fatalf("listen ephemeral loopback: %v", err)
		}
		tcpLn := ln.(*net.TCPListener)
		lns[i] = tcpLn
		addrs[i] = tcpLn.Addr().String()
	}
	for i, tcpLn := range lns {
		if keep[i] {
			held = append(held, tcpLn)
			lnToClose := tcpLn
			t.Cleanup(func() { _ = lnToClose.Close() })
		} else {
			_ = tcpLn.Close()
		}
	}
	return addrs, held
}

func writeOwnerFile(t *testing.T, path string, mode os.FileMode, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod file: %v", err)
	}
}

func marshalValidConfig(addrs [3]string, secretPath string) []byte {
	payload := map[string]any{
		"admin_listen":       addrs[0],
		"viewer_listen":      addrs[1],
		"host_listen":        addrs[2],
		"viewer_origin":      "https://viewer.frontera.example",
		"host_socket_target": "wss://host.frontera.example",
		"secret_file":        secretPath,
		"tenant_id":          int64(101),
		"client_id":          int64(202),
		"agent_id":           int64(303),
		"staff_user_id":      int64(404),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return raw
}

func assertNoLeak(t *testing.T, output string, forbidden ...string) {
	t.Helper()
	for _, secretOrInput := range forbidden {
		if secretOrInput != "" && strings.Contains(output, secretOrInput) {
			t.Fatalf("output leaked sensitive input %q in %q", secretOrInput, output)
		}
	}
}

func newTestHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func TestRefuseRootAndUIDMismatch(t *testing.T) {
	cases := []struct {
		name      string
		uid, euid int
	}{
		{"root_both", 0, 0},
		{"root_uid_only", 0, 1000},
		{"root_euid_only", 1000, 0},
		{"negative_uid", -1, 1000},
		{"mismatched_nonroot", 1000, 1001},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			code := runWithEnv(context.Background(), []string{"-config", "/sensitive/gateway.json"}, &stderr, gatewayEnv{
				getuid:  func() int { return tc.uid },
				geteuid: func() int { return tc.euid },
			})
			if code == 0 {
				t.Fatal("expected nonzero exit")
			}
			assertNoLeak(t, stderr.String(), "/sensitive/gateway.json", "gateway.json")
		})
	}
}

func TestCLIFlagsAndModes(t *testing.T) {
	requireNonRoot(t)
	dir := cleanTempDir(t)
	addrs, _ := reserveLoopbackAddrs(t, 0, 1, 2)
	secretPath := filepath.Join(dir, "broker.secret")
	configPath := filepath.Join(dir, "gateway.json")

	writeOwnerFile(t, secretPath, 0o400, []byte(testBrokerSecret+"\n"))
	writeOwnerFile(t, configPath, 0o600, marshalValidConfig(addrs, secretPath))

	// Check-only succeeds without opening already-bound listeners and prints nothing.
	for _, validArgs := range [][]string{
		{"-config", configPath},
		{"--config", configPath},
		{"-config=" + configPath},
		{"--config=" + configPath},
	} {
		var stderr bytes.Buffer
		var captured managed.StaffTunnelConfig
		var shutdownCalled bool
		code := runWithEnv(context.Background(), validArgs, &stderr, gatewayEnv{
			newStaffHandler: func(cfg managed.StaffTunnelConfig) (staffTunnelHandler, error) {
				captured = cfg
				h, err := managed.NewStaffTunnelHandler(cfg)
				if err != nil {
					return nil, err
				}
				return &spyStaffHandler{
					inner: h,
					onShutdown: func(ctx context.Context) error {
						shutdownCalled = true
						return h.Shutdown(ctx)
					},
				}, nil
			},
		})
		if code != 0 {
			t.Fatalf("check-only args %v failed with code %d (%q)", validArgs, code, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("expected silent check-only success, got %q", stderr.String())
		}
		if !shutdownCalled {
			t.Fatal("expected staff handler Shutdown cleanup during check-only validation")
		}
		if captured.Secret != testBrokerSecret ||
			captured.HostOrigin != fixedHostOrigin ||
			captured.ViewerOrigin != "https://viewer.frontera.example" ||
			captured.HostSocketTarget != "wss://host.frontera.example" ||
			captured.Scope.Destination != (managed.Destination{TenantID: 101, ClientID: 202, AgentID: 303}) ||
			captured.Scope.StaffID != 404 ||
			captured.Authority == nil || captured.Relay == nil {
			t.Fatalf("unexpected StaffTunnelConfig: %+v", captured)
		}
	}

	badArgSets := [][]string{
		nil,
		{},
		{configPath},
		{"-serve"},
		{"-config"},
		{"-config", ""},
		{"-config="},
		{"-config", "relative/gateway.json"},
		{"-config", dir + "/../" + filepath.Base(dir) + "/gateway.json"},
		{"-config", configPath + "/"},
		{"-config", "/"},
		{"-config", configPath, "-config", configPath},
		{"-config=" + configPath, "--config=" + configPath},
		{"-config", configPath, "-serve", "-serve"},
		{"-config", configPath, "-serve", "--serve"},
		{"-config", configPath, "-serve=true"},
		{"-config", configPath, "-serve=false"},
		{"-config", configPath, "-serve="},
		{"-config", configPath, "-check"},
		{"-config", configPath, "-pilot"},
		{"-config", configPath, "-pilot-file", configPath},
		{"-config", configPath, "-web", dir},
		{"-config", configPath, "--help"},
		{"-config", configPath, "--"},
		{"-config", configPath, "positional"},
		{"-config", configPath + "\n"},
		{"-config", configPath + "\x7f"},
	}
	for _, args := range badArgSets {
		var stderr bytes.Buffer
		if code := run(context.Background(), args, &stderr); code == 0 {
			t.Fatalf("expected bad args %v to fail", args)
		}
		assertNoLeak(t, stderr.String(), configPath, secretPath, dir, testBrokerSecret)
	}
}

func TestFileSecuritySymlinksPermissionsOwnershipAndFIFO(t *testing.T) {
	requireNonRoot(t)
	dir := cleanTempDir(t)
	addrs, _ := reserveLoopbackAddrs(t, 0, 1, 2)

	realSub := filepath.Join(dir, "real")
	if err := os.Mkdir(realSub, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	symSub := filepath.Join(dir, "symdir")
	if err := os.Symlink(realSub, symSub); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}

	secretPath := filepath.Join(realSub, "broker.secret")
	configPath := filepath.Join(realSub, "gateway.json")
	writeOwnerFile(t, secretPath, 0o600, []byte(testBrokerSecret))
	writeOwnerFile(t, configPath, 0o600, marshalValidConfig(addrs, secretPath))

	// Leaf symlinks rejected for both config and secret.
	leafConfigSym := filepath.Join(dir, "config-link.json")
	if err := os.Symlink(configPath, leafConfigSym); err != nil {
		t.Fatalf("symlink config: %v", err)
	}
	leafSecretSym := filepath.Join(dir, "secret-link")
	if err := os.Symlink(secretPath, leafSecretSym); err != nil {
		t.Fatalf("symlink secret: %v", err)
	}

	var stderr bytes.Buffer
	if run(context.Background(), []string{"-config", leafConfigSym}, &stderr) == 0 {
		t.Fatal("expected leaf symlink config to be rejected")
	}
	if run(context.Background(), []string{"-config", filepath.Join(symSub, "gateway.json")}, &stderr) == 0 {
		t.Fatal("expected parent-dir symlink config to be rejected")
	}
	uid := uint32(os.Geteuid())
	if data, _, err := readSecureFileWith(configPath, uid, maxConfigFileBytes, false); err != nil || len(data) == 0 {
		t.Fatalf("expected fallback walk reader to accept valid regular file: err=%v", err)
	}
	if _, _, err := readSecureFileWith(leafConfigSym, uid, maxConfigFileBytes, false); err == nil {
		t.Fatal("expected fallback walk reader to reject leaf symlink")
	}
	if _, _, err := readSecureFileWith(filepath.Join(symSub, "gateway.json"), uid, maxConfigFileBytes, false); err == nil {
		t.Fatal("expected fallback walk reader to reject parent symlink")
	}

	cfgWithLeafSymSecret := filepath.Join(realSub, "cfg-sym-secret.json")
	writeOwnerFile(t, cfgWithLeafSymSecret, 0o600, marshalValidConfig(addrs, leafSecretSym))
	if run(context.Background(), []string{"-config", cfgWithLeafSymSecret}, &stderr) == 0 {
		t.Fatal("expected leaf symlink secret to be rejected")
	}

	cfgWithParentSymSecret := filepath.Join(realSub, "cfg-parent-sym-secret.json")
	writeOwnerFile(t, cfgWithParentSymSecret, 0o600, marshalValidConfig(addrs, filepath.Join(symSub, "broker.secret")))
	if run(context.Background(), []string{"-config", cfgWithParentSymSecret}, &stderr) == 0 {
		t.Fatal("expected parent-dir symlink secret to be rejected")
	}

	// Valid 0400 and 0600 accepted; owner-executable and non-owner modes rejected.
	for _, goodMode := range []os.FileMode{0o400, 0o600} {
		goodSec := filepath.Join(realSub, "goodmode-sec")
		goodCfg := filepath.Join(realSub, "goodmode-cfg.json")
		writeOwnerFile(t, goodSec, goodMode, []byte(testBrokerSecret))
		writeOwnerFile(t, goodCfg, goodMode, marshalValidConfig(addrs, goodSec))
		if run(context.Background(), []string{"-config", goodCfg}, &stderr) != 0 {
			t.Fatalf("expected mode %#o to succeed", goodMode)
		}
		_ = os.Remove(goodCfg)
		_ = os.Remove(goodSec)
	}
	for _, badMode := range []os.FileMode{0o644, 0o640, 0o604, 0o666, 0o200, 0o700, 0o500, 0o300, 0o100} {
		badCfg := filepath.Join(realSub, "badmode-cfg.json")
		writeOwnerFile(t, badCfg, badMode, marshalValidConfig(addrs, secretPath))
		if run(context.Background(), []string{"-config", badCfg}, &stderr) == 0 {
			t.Fatalf("expected config mode %#o to fail", badMode)
		}
		if _, _, err := readSecureFileWith(badCfg, uid, maxConfigFileBytes, false); err == nil {
			t.Fatalf("expected fallback reader to reject mode %#o", badMode)
		}

		badSec := filepath.Join(realSub, "badmode-sec")
		writeOwnerFile(t, badSec, badMode, []byte(testBrokerSecret))
		refCfg := filepath.Join(realSub, "ref-badsec.json")
		writeOwnerFile(t, refCfg, 0o600, marshalValidConfig(addrs, badSec))
		if run(context.Background(), []string{"-config", refCfg}, &stderr) == 0 {
			t.Fatalf("expected secret mode %#o to fail", badMode)
		}
		_ = os.Remove(badCfg)
		_ = os.Remove(badSec)
		_ = os.Remove(refCfg)
	}

	// File owned by different UID than current nonroot user.
	otherUID := os.Geteuid() + 1
	if runWithEnv(context.Background(), []string{"-config", configPath}, &stderr, gatewayEnv{
		getuid:  func() int { return otherUID },
		geteuid: func() int { return otherUID },
	}) == 0 {
		t.Fatal("expected file UID mismatch to fail")
	}

	// Same path and size-valid hard-link aliases (nlink > 1) rejected for both secret and config.
	samePathCfg := filepath.Join(realSub, "same-path.json")
	writeOwnerFile(t, samePathCfg, 0o600, marshalValidConfig(addrs, samePathCfg))
	if run(context.Background(), []string{"-config", samePathCfg}, &stderr) == 0 {
		t.Fatal("expected identical config and secret path to fail")
	}

	aliasedSecret := filepath.Join(realSub, "aliased.secret")
	aliasedSecretLink := filepath.Join(realSub, "aliased.secret.link")
	cfgForAliasedSecret := filepath.Join(realSub, "cfg-for-aliased-secret.json")
	writeOwnerFile(t, aliasedSecret, 0o400, []byte(testBrokerSecret))
	if err := os.Link(aliasedSecret, aliasedSecretLink); err != nil {
		t.Fatalf("hardlink secret: %v", err)
	}
	writeOwnerFile(t, cfgForAliasedSecret, 0o600, marshalValidConfig(addrs, aliasedSecret))
	if run(context.Background(), []string{"-config", cfgForAliasedSecret}, &stderr) == 0 {
		t.Fatal("expected hard-linked secret within size limit to fail")
	}
	if _, _, err := readSecureFileWith(aliasedSecret, uid, maxSecretFileBytes, false); err == nil {
		t.Fatal("expected fallback reader to reject hard-linked secret")
	}
	if err := os.Remove(aliasedSecretLink); err != nil {
		t.Fatalf("remove secret hardlink: %v", err)
	}
	if run(context.Background(), []string{"-config", cfgForAliasedSecret}, &stderr) != 0 {
		t.Fatal("expected secret to succeed once extra hard link was removed")
	}

	aliasedCfg := filepath.Join(realSub, "aliased-cfg.json")
	aliasedCfgLink := filepath.Join(realSub, "aliased-cfg.link.json")
	writeOwnerFile(t, aliasedCfg, 0o600, marshalValidConfig(addrs, secretPath))
	if err := os.Link(aliasedCfg, aliasedCfgLink); err != nil {
		t.Fatalf("hardlink config: %v", err)
	}
	if run(context.Background(), []string{"-config", aliasedCfg}, &stderr) == 0 {
		t.Fatal("expected hard-linked config to fail")
	}
	if _, _, err := readSecureFileWith(aliasedCfg, uid, maxConfigFileBytes, false); err == nil {
		t.Fatal("expected fallback reader to reject hard-linked config")
	}
	if err := os.Remove(aliasedCfgLink); err != nil {
		t.Fatalf("remove config hardlink: %v", err)
	}
	if run(context.Background(), []string{"-config", aliasedCfg}, &stderr) != 0 {
		t.Fatal("expected config to succeed once extra hard link was removed")
	}

	// Oversized config and secret files rejected.
	bigCfg := filepath.Join(realSub, "oversized.json")
	writeOwnerFile(t, bigCfg, 0o600, bytes.Repeat([]byte(" "), maxConfigFileBytes+1))
	if run(context.Background(), []string{"-config", bigCfg}, &stderr) == 0 {
		t.Fatal("expected oversized config file to fail")
	}
	bigSec := filepath.Join(realSub, "oversized.secret")
	writeOwnerFile(t, bigSec, 0o600, bytes.Repeat([]byte("a"), maxSecretFileBytes+1))
	bigSecCfg := filepath.Join(realSub, "oversized-sec.json")
	writeOwnerFile(t, bigSecCfg, 0o600, marshalValidConfig(addrs, bigSec))
	if run(context.Background(), []string{"-config", bigSecCfg}, &stderr) == 0 {
		t.Fatal("expected oversized secret file to fail")
	}

	// FIFO (named pipe) with no writer must be rejected before any data open (both Openat2 and fallback).
	fifoPath := filepath.Join(realSub, "config.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	execCfgPath := filepath.Join(realSub, "exec.json")
	writeOwnerFile(t, execCfgPath, 0o700, marshalValidConfig(addrs, secretPath))

	if ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK); err == nil {
		defer func() { _ = unix.Close(ifd) }()
		var eventBuf [256]byte

		// Positive control: verified regular file emits IN_OPEN when opened for data.
		if _, err := unix.InotifyAddWatch(ifd, configPath, unix.IN_OPEN); err != nil {
			t.Fatalf("inotify watch regular file: %v", err)
		}
		if _, _, err := readSecureFile(configPath, uid, maxConfigFileBytes); err != nil {
			t.Fatalf("readSecureFile valid config: %v", err)
		}
		if n, err := unix.Read(ifd, eventBuf[:]); err != nil || n <= 0 {
			t.Fatalf("expected IN_OPEN on verified regular file read, got n=%d err=%v", n, err)
		}

		// Unverified FIFO and executable regular file must NOT emit IN_OPEN on either opener.
		if _, err := unix.InotifyAddWatch(ifd, fifoPath, unix.IN_OPEN); err != nil {
			t.Fatalf("inotify watch fifo: %v", err)
		}
		if _, err := unix.InotifyAddWatch(ifd, execCfgPath, unix.IN_OPEN); err != nil {
			t.Fatalf("inotify watch exec file: %v", err)
		}
		for _, allowOpenat2 := range []bool{true, false} {
			if _, _, err := readSecureFileWith(fifoPath, uid, maxConfigFileBytes, allowOpenat2); err == nil {
				t.Fatalf("expected FIFO rejection (allowOpenat2=%v)", allowOpenat2)
			}
			if _, _, err := readSecureFileWith(execCfgPath, uid, maxConfigFileBytes, allowOpenat2); err == nil {
				t.Fatalf("expected 0700 file rejection (allowOpenat2=%v)", allowOpenat2)
			}
		}
		if n, err := unix.Read(ifd, eventBuf[:]); !errors.Is(err, unix.EAGAIN) || n > 0 {
			t.Fatalf("unverified file was opened for data: n=%d err=%v", n, err)
		}
	}

	fifoDone := make(chan int, 1)
	go func() {
		var buf bytes.Buffer
		fifoDone <- run(context.Background(), []string{"-config", fifoPath}, &buf)
	}()
	select {
	case code := <-fifoDone:
		if code == 0 {
			t.Fatal("expected FIFO config to be rejected")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("opening FIFO config blocked")
	}

	assertNoLeak(t, stderr.String(), dir, realSub, secretPath, configPath, testBrokerSecret)
}

func TestConfigAndSecretValidation(t *testing.T) {
	requireNonRoot(t)
	dir := cleanTempDir(t)
	addrs, _ := reserveLoopbackAddrs(t, 0, 1, 2)
	secretPath := filepath.Join(dir, "broker.secret")
	writeOwnerFile(t, secretPath, 0o600, []byte(testBrokerSecret))

	baseJSON := func(overrides map[string]string) string {
		fields := []struct{ k, v string }{
			{"admin_listen", `"` + addrs[0] + `"`},
			{"viewer_listen", `"` + addrs[1] + `"`},
			{"host_listen", `"` + addrs[2] + `"`},
			{"viewer_origin", `"https://viewer.frontera.example"`},
			{"host_socket_target", `"wss://host.frontera.example"`},
			{"secret_file", `"` + secretPath + `"`},
			{"tenant_id", `101`},
			{"client_id", `202`},
			{"agent_id", `303`},
			{"staff_user_id", `404`},
		}
		var parts []string
		for _, f := range fields {
			val, ok := overrides[f.k]
			if ok && val == "<OMIT>" {
				continue
			}
			if ok {
				parts = append(parts, `"`+f.k+`":`+val)
			} else {
				parts = append(parts, `"`+f.k+`":`+f.v)
			}
		}
		if extra, ok := overrides["<EXTRA>"]; ok {
			parts = append(parts, extra)
		}
		return "{" + strings.Join(parts, ",") + "}"
	}

	invalidConfigs := []struct {
		name string
		raw  []byte
	}{
		{"invalid_utf8", []byte{0x7b, 0xff, 0x7d}},
		{"empty", nil},
		{"array_top", []byte(`[]`)},
		{"missing_staff_id", []byte(baseJSON(map[string]string{"staff_user_id": "<OMIT>"}))},
		{"unknown_field", []byte(baseJSON(map[string]string{"<EXTRA>": `"pilot":true`}))},
		{"duplicate_literal_key", []byte(baseJSON(map[string]string{"<EXTRA>": `"tenant_id":102`}))},
		{"duplicate_escaped_key", []byte(baseJSON(map[string]string{"<EXTRA>": `"tenant\u005fid":102`}))},
		{"extra_trailing_object", []byte(baseJSON(nil) + `{}`)},
		{"extra_trailing_comma", []byte(baseJSON(nil) + `,`)},
		{"null_string", []byte(baseJSON(map[string]string{"viewer_origin": `null`}))},
		{"null_number", []byte(baseJSON(map[string]string{"tenant_id": `null`}))},
		{"nested_object", []byte(baseJSON(map[string]string{"viewer_origin": `{}`}))},
		{"nested_array", []byte(baseJSON(map[string]string{"tenant_id": `[1]`}))},
		{"bool_id_true", []byte(baseJSON(map[string]string{"tenant_id": `true`}))},
		{"bool_id_false", []byte(baseJSON(map[string]string{"staff_user_id": `false`}))},
		{"string_id", []byte(baseJSON(map[string]string{"agent_id": `"303"`}))},
		{"zero_id", []byte(baseJSON(map[string]string{"client_id": `0`}))},
		{"negative_id", []byte(baseJSON(map[string]string{"tenant_id": `-5`}))},
		{"float_id", []byte(baseJSON(map[string]string{"tenant_id": `1.0`}))},
		{"exp_id", []byte(baseJSON(map[string]string{"tenant_id": `1e2`}))},
		{"overflow_id", []byte(baseJSON(map[string]string{"tenant_id": `9223372036854775808`}))},
		{"duplicate_listen_admin_viewer", []byte(baseJSON(map[string]string{"viewer_listen": `"` + addrs[0] + `"`}))},
		{"duplicate_listen_viewer_host", []byte(baseJSON(map[string]string{"host_listen": `"` + addrs[1] + `"`}))},
		{"privileged_port", []byte(baseJSON(map[string]string{"admin_listen": `"127.0.0.1:1023"`}))},
		{"zero_port", []byte(baseJSON(map[string]string{"admin_listen": `"127.0.0.1:0"`}))},
		{"high_port", []byte(baseJSON(map[string]string{"admin_listen": `"127.0.0.1:65536"`}))},
		{"leading_zero_port", []byte(baseJSON(map[string]string{"admin_listen": `"127.0.0.1:08080"`}))},
		{"localhost_listen", []byte(baseJSON(map[string]string{"admin_listen": `"localhost:8080"`}))},
		{"wildcard_listen", []byte(baseJSON(map[string]string{"admin_listen": `"0.0.0.0:8080"`}))},
		{"ipv6_listen", []byte(baseJSON(map[string]string{"admin_listen": `"[::1]:8080"`}))},
		{"bracket_ipv4_listen", []byte(baseJSON(map[string]string{"admin_listen": `"[127.0.0.1]:8080"`}))},
		{"other_loopback_ip", []byte(baseJSON(map[string]string{"admin_listen": `"127.0.0.2:8080"`}))},
		{"viewer_http_scheme", []byte(baseJSON(map[string]string{"viewer_origin": `"http://viewer.frontera.example"`}))},
		{"viewer_trailing_slash", []byte(baseJSON(map[string]string{"viewer_origin": `"https://viewer.frontera.example/"`}))},
		{"viewer_with_path", []byte(baseJSON(map[string]string{"viewer_origin": `"https://viewer.frontera.example/app"`}))},
		{"viewer_default_port_443", []byte(baseJSON(map[string]string{"viewer_origin": `"https://viewer.frontera.example:443"`}))},
		{"viewer_uppercase", []byte(baseJSON(map[string]string{"viewer_origin": `"https://Viewer.frontera.example"`}))},
		{"viewer_ambiguous_short_ipv4", []byte(baseJSON(map[string]string{"viewer_origin": `"https://127.1:8443"`}))},
		{"viewer_ambiguous_octal_ipv4", []byte(baseJSON(map[string]string{"viewer_origin": `"https://0177.0.0.1:8443"`}))},
		{"viewer_ambiguous_int_ipv4", []byte(baseJSON(map[string]string{"viewer_origin": `"https://2130706433:8443"`}))},
		{"viewer_bracketed_dns", []byte(baseJSON(map[string]string{"viewer_origin": `"https://[viewer.frontera.example]"`}))},
		{"host_https_scheme", []byte(baseJSON(map[string]string{"host_socket_target": `"https://host.frontera.example"`}))},
		{"host_ws_scheme", []byte(baseJSON(map[string]string{"host_socket_target": `"ws://host.frontera.example"`}))},
		{"host_trailing_slash", []byte(baseJSON(map[string]string{"host_socket_target": `"wss://host.frontera.example/"`}))},
		{"host_with_path", []byte(baseJSON(map[string]string{"host_socket_target": `"wss://host.frontera.example/frontera/v2/control"`}))},
		{"host_default_port_443", []byte(baseJSON(map[string]string{"host_socket_target": `"wss://host.frontera.example:443"`}))},
		{"host_same_as_viewer_origin", []byte(baseJSON(map[string]string{"host_socket_target": `"wss://viewer.frontera.example"`}))},
		{"host_same_as_viewer_listen", []byte(baseJSON(map[string]string{"host_socket_target": `"wss://` + addrs[1] + `"`}))},
		{"relative_secret_path", []byte(baseJSON(map[string]string{"secret_file": `"broker.secret"`}))},
		{"dirty_secret_path", []byte(baseJSON(map[string]string{"secret_file": `"` + dir + `/./broker.secret"`}))},
	}

	cfgPath := filepath.Join(dir, "bad.json")
	for _, tc := range invalidConfigs {
		t.Run(tc.name, func(t *testing.T) {
			writeOwnerFile(t, cfgPath, 0o600, tc.raw)
			var stderr bytes.Buffer
			if run(context.Background(), []string{"-config", cfgPath}, &stderr) == 0 {
				t.Fatalf("expected invalid config %s to fail", tc.name)
			}
			assertNoLeak(t, stderr.String(), cfgPath, secretPath, testBrokerSecret, "viewer.frontera.example", addrs[0])
		})
	}

	invalidSecrets := []struct {
		name string
		raw  string
	}{
		{"all_zeros", strings.Repeat("0", 64)},
		{"all_zeros_lf", strings.Repeat("0", 64) + "\n"},
		{"uppercase_hex", strings.ToUpper(testBrokerSecret)},
		{"short_62", testBrokerSecret[:62]},
		{"long_66", testBrokerSecret + "ab"},
		{"non_hex", strings.Repeat("g", 64)},
		{"crlf", testBrokerSecret + "\r\n"},
		{"double_lf", testBrokerSecret + "\n\n"},
		{"trailing_space", testBrokerSecret + " "},
		{"leading_space", " " + testBrokerSecret[:63]},
	}
	badSecPath := filepath.Join(dir, "bad.secret")
	validCfgForBadSec := filepath.Join(dir, "valid-for-bad-sec.json")
	writeOwnerFile(t, validCfgForBadSec, 0o600, marshalValidConfig(addrs, badSecPath))
	for _, tc := range invalidSecrets {
		t.Run("secret_"+tc.name, func(t *testing.T) {
			writeOwnerFile(t, badSecPath, 0o600, []byte(tc.raw))
			var stderr bytes.Buffer
			if run(context.Background(), []string{"-config", validCfgForBadSec}, &stderr) == 0 {
				t.Fatalf("expected invalid secret %s to fail", tc.name)
			}
			assertNoLeak(t, stderr.String(), badSecPath, validCfgForBadSec, tc.raw)
		})
	}
}

func TestOriginAndConfigParserDirect(t *testing.T) {
	maxLabel := strings.Repeat("a", 63)
	// 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 chars total.
	maxHost253 := maxLabel + "." + maxLabel + "." + maxLabel + "." + strings.Repeat("b", 61)
	overHost254 := maxLabel + "." + maxLabel + "." + maxLabel + "." + strings.Repeat("b", 62)

	validOrigins := []struct {
		raw      string
		scheme   string
		wantHost string
		wantPort int
	}{
		{"https://viewer.frontera.example", "https", "viewer.frontera.example", 443},
		{"wss://host.frontera.example", "wss", "host.frontera.example", 443},
		{"https://a.bc", "https", "a.bc", 443},
		{"https://sub-1.frontera.example:8443", "https", "sub-1.frontera.example:8443", 8443},
		{"https://viewer.frontera.example:80", "https", "viewer.frontera.example:80", 80},
		{"wss://host.frontera.example:65535", "wss", "host.frontera.example:65535", 65535},
		{"https://127.0.0.1:1024", "https", "127.0.0.1:1024", 1024},
		{"wss://127.0.0.1:65535", "wss", "127.0.0.1:65535", 65535},
		{"https://" + maxHost253, "https", maxHost253, 443},
	}
	for _, tc := range validOrigins {
		host, port, err := parseCanonicalOrigin(tc.raw, tc.scheme)
		if err != nil || host != tc.wantHost || port != tc.wantPort {
			t.Fatalf("parseCanonicalOrigin(%q, %q) = (%q, %d, %v), want (%q, %d, nil)",
				tc.raw, tc.scheme, host, port, err, tc.wantHost, tc.wantPort)
		}
	}

	invalidOrigins := []struct {
		name   string
		raw    string
		scheme string
	}{
		{"loopback_omitted_port", "https://127.0.0.1", "https"},
		{"loopback_port_443", "https://127.0.0.1:443", "https"},
		{"loopback_low_port_80", "https://127.0.0.1:80", "https"},
		{"loopback_low_port_1023", "wss://127.0.0.1:1023", "wss"},
		{"loopback_leading_zero", "https://127.0.0.1:01024", "https"},
		{"loopback_high_port", "https://127.0.0.1:65536", "https"},
		{"other_loopback_ip", "https://127.0.0.2:8443", "https"},
		{"private_ipv4", "https://10.0.0.1:8443", "https"},
		{"rfc1918_ipv4", "wss://192.168.1.10:8443", "wss"},
		{"public_ipv4", "https://203.0.113.10", "https"},
		{"public_ipv4_port", "https://203.0.113.10:8443", "https"},
		{"ipv6_loopback_port", "https://[::1]:8443", "https"},
		{"ipv6_loopback", "https://[::1]", "https"},
		{"ipv6_public", "wss://[2001:db8::1]:8443", "wss"},
		{"bare_localhost", "https://localhost", "https"},
		{"bare_localhost_port", "https://localhost:8443", "https"},
		{"dot_localhost", "https://viewer.localhost", "https"},
		{"nested_dot_localhost", "wss://a.b.localhost:8443", "wss"},
		{"reserved_host_invalid", "https://frontera-host.invalid", "https"},
		{"dot_invalid", "https://viewer.invalid", "https"},
		{"dot_invalid_port", "wss://host.invalid:8443", "wss"},
		{"reserved_staff_internal", "https://staff.frontera.internal", "https"},
		{"reserved_staff_internal_port", "wss://staff.frontera.internal:8443", "wss"},
		{"reserved_admin_internal", "https://admin.frontera.internal", "https"},
		{"reserved_admin_internal_wss", "wss://admin.frontera.internal", "wss"},
		{"single_label_dns", "https://intranet:8443", "https"},
		{"punycode_first_label", "https://xn--viewer-kva.frontera.example", "https"},
		{"punycode_middle_label", "https://viewer.xn--frontera-kva.example", "https"},
		{"punycode_final_label", "https://viewer.frontera.xn--fiqs8s", "https"},
		{"final_label_len_1", "https://viewer.frontera.a", "https"},
		{"final_label_len_64", "https://viewer.frontera." + strings.Repeat("a", 64), "https"},
		{"final_label_alnum", "https://viewer.frontera.c0m", "https"},
		{"final_label_hyphen", "https://viewer.frontera.co-uk", "https"},
		{"final_label_digits", "https://viewer.frontera.123", "https"},
		{"label_len_64", "https://" + strings.Repeat("a", 64) + ".example", "https"},
		{"host_len_254", "https://" + overHost254, "https"},
		{"leading_hyphen", "https://-viewer.frontera.example", "https"},
		{"trailing_hyphen", "https://viewer-.frontera.example", "https"},
		{"trailing_dot", "https://viewer.frontera.example.", "https"},
		{"leading_dot", "https://.viewer.frontera.example", "https"},
		{"double_dot", "https://viewer..example", "https"},
		{"explicit_443", "https://viewer.frontera.example:443", "https"},
		{"leading_zero_port", "https://viewer.frontera.example:08443", "https"},
		{"zero_port", "https://viewer.frontera.example:0", "https"},
		{"port_overflow", "https://viewer.frontera.example:65536", "https"},
		{"empty_port", "https://viewer.frontera.example:", "https"},
		{"trailing_slash", "https://viewer.frontera.example/", "https"},
		{"with_path", "wss://host.frontera.example/ws", "wss"},
		{"with_query", "https://viewer.frontera.example?a=1", "https"},
		{"with_fragment", "https://viewer.frontera.example#frag", "https"},
		{"with_userinfo", "https://user@viewer.frontera.example", "https"},
	}
	for _, tc := range invalidOrigins {
		if host, port, err := parseCanonicalOrigin(tc.raw, tc.scheme); err == nil {
			t.Fatalf("expected invalid origin %s (%q) to fail, got host=%q port=%d", tc.name, tc.raw, host, port)
		}
	}

	const cfgPath = "/etc/frontera/gateway.json"
	mkDirectJSON := func(viewerOrigin, hostTarget, secretFile string) []byte {
		return []byte(`{` +
			`"admin_listen":"127.0.0.1:18080",` +
			`"viewer_listen":"127.0.0.1:18081",` +
			`"host_listen":"127.0.0.1:18082",` +
			`"viewer_origin":` + viewerOrigin + `,` +
			`"host_socket_target":` + hostTarget + `,` +
			`"secret_file":` + secretFile + `,` +
			`"tenant_id":1,"client_id":2,"agent_id":3,"staff_user_id":4}`)
	}

	// Distinct DNS hosts sharing default port 443 and distinct synthetic loopback ports >= 1024 succeed.
	if cfg, err := decodeGatewayConfig(mkDirectJSON(
		`"https://viewer.frontera.example"`,
		`"wss://host.frontera.example"`,
		`"/etc/frontera/broker.secret"`,
	), cfgPath); err != nil || cfg.viewerHost != "viewer.frontera.example" || cfg.hostTargetHost != "host.frontera.example" {
		t.Fatalf("expected distinct DNS hosts on 443 to pass, got cfg=%+v err=%v", cfg, err)
	}
	if cfg, err := decodeGatewayConfig(mkDirectJSON(
		`"https://127.0.0.1:18443"`,
		`"wss://127.0.0.1:19443"`,
		`"/etc/frontera/broker.secret"`,
	), cfgPath); err != nil || cfg.viewerHost != "127.0.0.1:18443" || cfg.hostTargetHost != "127.0.0.1:19443" {
		t.Fatalf("expected distinct synthetic loopback origins to pass, got cfg=%+v err=%v", cfg, err)
	}

	// Endpoint colliding with ANY Go listener (including its own plaintext listener) must fail directly.
	collisions := []struct {
		name         string
		viewerOrigin string
		hostTarget   string
	}{
		{"viewer_loopback_own_listener", `"https://127.0.0.1:18081"`, `"wss://host.frontera.example"`},
		{"viewer_dns_own_listener_port", `"https://viewer.frontera.example:18081"`, `"wss://host.frontera.example"`},
		{"viewer_admin_listener_port", `"https://viewer.frontera.example:18080"`, `"wss://host.frontera.example"`},
		{"viewer_host_listener_port", `"https://127.0.0.1:18082"`, `"wss://host.frontera.example"`},
		{"host_loopback_own_listener", `"https://viewer.frontera.example"`, `"wss://127.0.0.1:18082"`},
		{"host_dns_own_listener_port", `"https://viewer.frontera.example"`, `"wss://host.frontera.example:18082"`},
		{"host_admin_listener_port", `"https://viewer.frontera.example"`, `"wss://host.frontera.example:18080"`},
		{"host_viewer_listener_port", `"https://viewer.frontera.example"`, `"wss://127.0.0.1:18081"`},
		{"same_loopback_authority", `"https://127.0.0.1:18443"`, `"wss://127.0.0.1:18443"`},
		{"same_dns_authority_port", `"https://same.frontera.example:18443"`, `"wss://same.frontera.example:18443"`},
		{"same_dns_name_different_ports", `"https://same.frontera.example"`, `"wss://same.frontera.example:18443"`},
		{"viewer_loopback_matches_host_dns_port", `"https://127.0.0.1:18443"`, `"wss://host.frontera.example:18443"`},
		{"host_loopback_matches_viewer_dns_port", `"https://viewer.frontera.example:18443"`, `"wss://127.0.0.1:18443"`},
	}
	for _, tc := range collisions {
		if _, err := decodeGatewayConfig(mkDirectJSON(tc.viewerOrigin, tc.hostTarget, `"/etc/frontera/broker.secret"`), cfgPath); err == nil {
			t.Fatalf("expected listener/authority collision %s to fail", tc.name)
		}
	}

	// Control characters in paths and malformed Unicode surrogate escapes (including alongside literal U+FFFD) must fail.
	badSecretExprs := []struct {
		name string
		expr string
	}{
		{"escaped_lf", `"/etc/frontera/broker\nsecret"`},
		{"escaped_tab", `"/etc/frontera/broker\tsecret"`},
		{"escaped_nul", `"/etc/frontera/broker\u0000secret"`},
		{"escaped_esc", `"/etc/frontera/broker\u001bsecret"`},
		{"escaped_del", `"/etc/frontera/broker\u007fsecret"`},
		{"escaped_c1_nel", `"/etc/frontera/broker\u0085secret"`},
		{"lone_high_surrogate", `"/etc/frontera/\ud800secret"`},
		{"lone_low_surrogate", `"/etc/frontera/\udc00secret"`},
		{"high_plus_ascii", `"/etc/frontera/\ud800\u0041secret"`},
		{"reversed_surrogates", `"/etc/frontera/\udc00\ud800secret"`},
		{"literal_fffd_with_lone_surrogate", "\"/etc/frontera/\xef\xbf\xbd\\ud800secret\""},
		{"escaped_fffd_with_lone_surrogate", `"/etc/frontera/\ufffd\ud800secret"`},
	}
	for _, tc := range badSecretExprs {
		if _, err := decodeGatewayConfig(mkDirectJSON(
			`"https://viewer.frontera.example"`,
			`"wss://host.frontera.example"`,
			tc.expr,
		), cfgPath); err == nil {
			t.Fatalf("expected secret_file expression %s to be rejected", tc.name)
		}
	}
	// Valid astral UTF-16 surrogate pair in clean path is decoded properly.
	if cfg, err := decodeGatewayConfig(mkDirectJSON(
		`"https://viewer.frontera.example"`,
		`"wss://host.frontera.example"`,
		`"/etc/frontera/\ud83d\ude00.secret"`,
	), cfgPath); err != nil || cfg.secretFile != "/etc/frontera/😀.secret" {
		t.Fatalf("expected valid surrogate pair path to decode, got cfg=%+v err=%v", cfg, err)
	}
}

func TestPrebindRollbackOnCollision(t *testing.T) {
	requireNonRoot(t)
	dir := cleanTempDir(t)

	for _, occupiedIdx := range []int{1, 2} {
		addrs, _ := reserveLoopbackAddrs(t, occupiedIdx)
		secretPath := filepath.Join(dir, "secret")
		configPath := filepath.Join(dir, "config.json")
		writeOwnerFile(t, secretPath, 0o600, []byte(testBrokerSecret+"\n"))
		writeOwnerFile(t, configPath, 0o600, marshalValidConfig(addrs, secretPath))

		var stderr bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		code := run(ctx, []string{"-config", configPath, "-serve"}, &stderr)
		cancel()
		if code == 0 {
			t.Fatalf("expected prebind failure when listener %d is occupied", occupiedIdx)
		}
		assertNoLeak(t, stderr.String(), addrs[0], addrs[1], addrs[2], configPath, secretPath)

		// Earlier prebound listeners must have been rolled back and immediately re-bindable.
		for j := range occupiedIdx {
			ln, err := net.Listen("tcp4", addrs[j])
			if err != nil {
				t.Fatalf("listener %d (%s) was not rolled back: %v", j, addrs[j], err)
			}
			_ = ln.Close()
		}
	}
}

func TestReadinessAudienceIsolationAndShutdownRestart(t *testing.T) {
	requireNonRoot(t)
	dir := cleanTempDir(t)
	addrs, _ := reserveLoopbackAddrs(t)
	secretPath := filepath.Join(dir, "broker.secret")
	configPath := filepath.Join(dir, "gateway.json")
	writeOwnerFile(t, secretPath, 0o600, []byte(testBrokerSecret+"\n"))
	writeOwnerFile(t, configPath, 0o600, marshalValidConfig(addrs, secretPath))

	startInstance := func() (context.CancelFunc, <-chan int) {
		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan struct{})
		done := make(chan int, 1)
		go func() {
			var stderr bytes.Buffer
			done <- runWithEnv(ctx, []string{"-config", configPath, "-serve"}, &stderr, gatewayEnv{
				onListening: func() { close(ready) },
			})
		}()
		select {
		case <-ready:
		case code := <-done:
			cancel()
			t.Fatalf("gateway exited early with code %d before listening", code)
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("timed out waiting for gateway listeners")
		}
		return cancel, done
	}

	cancel, done := startInstance()
	client := newTestHTTPClient()

	// 1. Admin GET /readyz succeeds with 200, no-store, minimal body, no detail.
	resp, err := client.Get("http://" + addrs[0] + "/readyz")
	if err != nil {
		cancel()
		t.Fatalf("GET /readyz: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("GET /readyz status = %d, want 200", resp.StatusCode)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		cancel()
		t.Fatalf("Cache-Control = %q, want no-store", resp.Header.Get("Cache-Control"))
	}
	if string(body) != `{"ok":true}` {
		cancel()
		t.Fatalf("unexpected /readyz body %q", string(body))
	}

	// Non-GET /readyz, query strings, forwarding headers, and legacy/tunnel paths on admin rejected.
	req, _ := http.NewRequest(http.MethodPost, "http://"+addrs[0]+"/readyz", nil)
	if r, err := client.Do(req); err != nil || r.StatusCode != http.StatusMethodNotAllowed {
		cancel()
		t.Fatalf("POST /readyz = %v, err=%v", r, err)
	} else {
		_ = r.Body.Close()
	}

	req, _ = http.NewRequest(http.MethodGet, "http://"+addrs[0]+"/readyz?echo=probe_token", nil)
	if r, err := client.Do(req); err != nil {
		cancel()
		t.Fatalf("query /readyz err: %v", err)
	} else {
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusNotFound || strings.Contains(string(b), "probe_token") {
			cancel()
			t.Fatalf("query /readyz status=%d body=%q", r.StatusCode, string(b))
		}
	}

	req, _ = http.NewRequest(http.MethodGet, "http://"+addrs[0]+"/readyz", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.10")
	if r, err := client.Do(req); err != nil || r.StatusCode != http.StatusForbidden {
		cancel()
		t.Fatalf("forwarded /readyz = %v, err=%v", r, err)
	} else {
		_ = r.Body.Close()
	}

	req, _ = http.NewRequest(http.MethodGet, "http://"+addrs[0]+"/v2/milepost", nil)
	if r, err := client.Do(req); err != nil || r.StatusCode != http.StatusMethodNotAllowed {
		cancel()
		t.Fatalf("GET /v2/milepost = %v, err=%v", r, err)
	} else {
		_ = r.Body.Close()
	}

	req, _ = http.NewRequest(http.MethodPost, "http://"+addrs[0]+"/v2/milepost", strings.NewReader(`{}`))
	req.Header.Set("Forwarded", "for=203.0.113.10")
	if r, err := client.Do(req); err != nil || r.StatusCode != http.StatusForbidden {
		cancel()
		t.Fatalf("forwarded /v2/milepost = %v, err=%v", r, err)
	} else {
		_ = r.Body.Close()
	}

	for _, badAdminPath := range []string{"/", "/v1/milepost", "/pilot", "/frontera/v2/control", "/frontera/v2/media"} {
		if r, err := client.Get("http://" + addrs[0] + badAdminPath); err != nil || r.StatusCode != http.StatusNotFound {
			cancel()
			t.Fatalf("admin path %s = %v, err=%v", badAdminPath, r, err)
		} else {
			_ = r.Body.Close()
		}
	}

	// 2. Audience isolation: viewer_listen and host_listen never serve /readyz or /v2/milepost,
	// and reject cross-audience Host/Origin headers.
	for _, audAddr := range []string{addrs[1], addrs[2]} {
		if r, err := client.Get("http://" + audAddr + "/readyz"); err != nil || r.StatusCode != http.StatusNotFound {
			cancel()
			t.Fatalf("audience %s GET /readyz = %v, err=%v", audAddr, r, err)
		} else {
			_ = r.Body.Close()
		}
		if r, err := client.Post("http://"+audAddr+"/v2/milepost", "application/json", strings.NewReader(`{}`)); err != nil ||
			(r.StatusCode != http.StatusMethodNotAllowed && r.StatusCode != http.StatusNotFound) {
			cancel()
			t.Fatalf("audience %s POST /v2/milepost = %v, err=%v", audAddr, r, err)
		} else {
			_ = r.Body.Close()
		}
	}

	// Host credentials/origin sent to viewer listener -> 403 Forbidden.
	wsReqViewerWrong, _ := http.NewRequest(http.MethodGet, "http://"+addrs[1]+"/frontera/v2/control", nil)
	wsReqViewerWrong.Host = "host.frontera.example"
	wsReqViewerWrong.Header.Set("Origin", fixedHostOrigin)
	wsReqViewerWrong.Header.Set("Connection", "Upgrade")
	wsReqViewerWrong.Header.Set("Upgrade", "websocket")
	wsReqViewerWrong.Header.Set("Sec-WebSocket-Version", "13")
	wsReqViewerWrong.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	if r, err := client.Do(wsReqViewerWrong); err != nil || r.StatusCode != http.StatusForbidden {
		cancel()
		t.Fatalf("host headers on viewer listener = %v, err=%v", r, err)
	} else {
		_ = r.Body.Close()
	}

	// Viewer credentials/origin sent to host listener -> 403 Forbidden.
	wsReqHostWrong, _ := http.NewRequest(http.MethodGet, "http://"+addrs[2]+"/frontera/v2/control", nil)
	wsReqHostWrong.Host = "viewer.frontera.example"
	wsReqHostWrong.Header.Set("Origin", "https://viewer.frontera.example")
	wsReqHostWrong.Header.Set("Connection", "Upgrade")
	wsReqHostWrong.Header.Set("Upgrade", "websocket")
	wsReqHostWrong.Header.Set("Sec-WebSocket-Version", "13")
	wsReqHostWrong.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	if r, err := client.Do(wsReqHostWrong); err != nil || r.StatusCode != http.StatusForbidden {
		cancel()
		t.Fatalf("viewer headers on host listener = %v, err=%v", r, err)
	} else {
		_ = r.Body.Close()
	}

	// 3. Graceful shutdown leaves zero sockets open and allows immediate restart on identical ports.
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("graceful shutdown exit code = %d, want 0", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("graceful shutdown timed out")
	}

	for _, addr := range addrs {
		if conn, err := net.DialTimeout("tcp4", addr, 500*time.Millisecond); err == nil {
			_ = conn.Close()
			t.Fatalf("listener %s still accepting connections after shutdown", addr)
		}
	}

	cancel2, done2 := startInstance()
	if r, err := client.Get("http://" + addrs[0] + "/readyz"); err != nil || r.StatusCode != http.StatusOK {
		cancel2()
		t.Fatalf("restarted GET /readyz = %v, err=%v", r, err)
	} else {
		_ = r.Body.Close()
	}
	cancel2()
	select {
	case code := <-done2:
		if code != 0 {
			t.Fatalf("second shutdown exit code = %d, want 0", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second shutdown timed out")
	}
	for _, addr := range addrs {
		if conn, err := net.DialTimeout("tcp4", addr, 500*time.Millisecond); err == nil {
			_ = conn.Close()
			t.Fatalf("listener %s still open after second shutdown", addr)
		}
	}
}

type spyStaffHandler struct {
	inner      http.Handler
	onServe    func(http.ResponseWriter, *http.Request)
	onShutdown func(context.Context) error
}

func (s *spyStaffHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.onServe != nil {
		s.onServe(w, r)
		return
	}
	if s.inner != nil {
		s.inner.ServeHTTP(w, r)
	}
}

func (s *spyStaffHandler) Shutdown(ctx context.Context) error {
	if s.onShutdown != nil {
		return s.onShutdown(ctx)
	}
	return nil
}

func TestShutdownAdmissionDrainStopWindowAndServeFailure(t *testing.T) {
	requireNonRoot(t)
	dir := cleanTempDir(t)
	secretPath := filepath.Join(dir, "broker.secret")
	configPath := filepath.Join(dir, "gateway.json")
	writeOwnerFile(t, secretPath, 0o600, []byte(testBrokerSecret))

	// 1. Deliberately delayed Stop reply AFTER broker Shutdown returns must still complete cleanly.
	t.Run("delayed_reply_after_broker_shutdown", func(t *testing.T) {
		addrs, _ := reserveLoopbackAddrs(t)
		writeOwnerFile(t, configPath, 0o600, marshalValidConfig(addrs, secretPath))

		inFlightEntered := make(chan struct{})
		releaseBrokerStop := make(chan struct{})
		brokerShutdownReturned := make(chan struct{})
		shutdownEntered := make(chan time.Duration, 1)

		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan struct{})
		done := make(chan int, 1)

		go func() {
			var stderr bytes.Buffer
			done <- runWithEnv(ctx, []string{"-config", configPath, "-serve"}, &stderr, gatewayEnv{
				onListening: func() { close(ready) },
				newStaffHandler: func(managed.StaffTunnelConfig) (staffTunnelHandler, error) {
					return &spyStaffHandler{
						onServe: func(w http.ResponseWriter, r *http.Request) {
							close(inFlightEntered)
							<-brokerShutdownReturned
							time.Sleep(35 * time.Millisecond)
							if r.Context().Err() != nil {
								w.WriteHeader(http.StatusServiceUnavailable)
								return
							}
							w.Header().Set("Content-Type", "application/json")
							w.WriteHeader(http.StatusOK)
							_, _ = io.WriteString(w, `{"state":"stop_confirmed"}`)
						},
						onShutdown: func(sctx context.Context) error {
							defer close(brokerShutdownReturned)
							deadline, ok := sctx.Deadline()
							if !ok {
								return errors.New("missing shutdown deadline")
							}
							shutdownEntered <- time.Until(deadline)
							select {
							case <-releaseBrokerStop:
								return nil
							case <-sctx.Done():
								return sctx.Err()
							}
						},
					}, nil
				},
			})
		}()

		select {
		case <-ready:
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("timed out waiting for server startup")
		}

		client := newTestHTTPClient()
		type stopResult struct {
			status int
			body   string
		}
		inFlightRespCh := make(chan stopResult, 1)
		go func() {
			r, err := client.Post("http://"+addrs[0]+"/v2/milepost", "application/json", strings.NewReader(`{}`))
			if err != nil {
				inFlightRespCh <- stopResult{status: -1}
				return
			}
			b, _ := io.ReadAll(r.Body)
			_ = r.Body.Close()
			inFlightRespCh <- stopResult{status: r.StatusCode, body: string(b)}
		}()

		select {
		case <-inFlightEntered:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("in-flight milepost request did not start")
		}

		cancel()

		var budget time.Duration
		select {
		case budget = <-shutdownEntered:
		case <-time.After(3 * time.Second):
			t.Fatal("staffHandler.Shutdown was not invoked promptly")
		}
		if budget < 2*time.Second || budget > 4*time.Second {
			t.Fatalf("unexpected Shutdown stop-confirmation budget %v", budget)
		}

		// While Shutdown is waiting for Stop confirmation, new admission must already be closed (503).
		for _, checkURL := range []string{
			"http://" + addrs[0] + "/readyz",
			"http://" + addrs[1] + "/frontera/v2/control",
			"http://" + addrs[2] + "/frontera/v2/control",
		} {
			r, err := client.Get(checkURL)
			if err != nil {
				t.Fatalf("drain check %s err: %v", checkURL, err)
			}
			_ = r.Body.Close()
			if r.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("expected 503 during shutdown drain for %s, got %d", checkURL, r.StatusCode)
			}
		}

		// Broker Shutdown returns first; caller reply finishes 35ms later during HTTP drain window.
		close(releaseBrokerStop)

		select {
		case res := <-inFlightRespCh:
			if res.status != http.StatusOK || res.body != `{"state":"stop_confirmed"}` {
				t.Fatalf("delayed stop reply = (%d, %q), want (200, stop_confirmed)", res.status, res.body)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("delayed in-flight stop request did not complete")
		}

		select {
		case code := <-done:
			if code != 0 {
				t.Fatalf("shutdown exit code = %d, want 0", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("gateway did not exit after delayed stop reply")
		}
	})

	// 2. Withheld receipt retains the 3.5s broker window, forces cancellation/closure after HTTP drain,
	// waits for outstanding handler cleanup, closes all sockets, and reports shutdown failure.
	t.Run("withheld_receipt_and_eventual_cleanup", func(t *testing.T) {
		addrs, _ := reserveLoopbackAddrs(t)
		writeOwnerFile(t, configPath, 0o600, marshalValidConfig(addrs, secretPath))

		inFlightEntered := make(chan struct{})
		var handlerCleanedUp atomic.Bool

		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan struct{})
		done := make(chan int, 1)
		var errOut bytes.Buffer

		go func() {
			done <- runWithEnv(ctx, []string{"-config", configPath, "-serve"}, &errOut, gatewayEnv{
				onListening: func() { close(ready) },
				newStaffHandler: func(managed.StaffTunnelConfig) (staffTunnelHandler, error) {
					return &spyStaffHandler{
						onServe: func(w http.ResponseWriter, r *http.Request) {
							close(inFlightEntered)
							<-r.Context().Done()
							time.Sleep(25 * time.Millisecond)
							handlerCleanedUp.Store(true)
						},
						onShutdown: func(sctx context.Context) error {
							<-sctx.Done()
							return sctx.Err()
						},
					}, nil
				},
			})
		}()

		select {
		case <-ready:
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("timed out waiting for server startup")
		}

		reqDone := make(chan struct{})
		go func() {
			defer close(reqDone)
			client := &http.Client{
				Timeout: 10 * time.Second,
				Transport: &http.Transport{
					DisableKeepAlives: true,
				},
			}
			r, err := client.Post("http://"+addrs[0]+"/v2/milepost", "application/json", strings.NewReader(`{}`))
			if err == nil {
				_ = r.Body.Close()
			}
		}()

		select {
		case <-inFlightEntered:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("in-flight milepost request did not start")
		}

		shutdownStart := time.Now()
		cancel()

		select {
		case code := <-done:
			elapsed := time.Since(shutdownStart)
			if code == 0 {
				t.Fatal("expected nonzero exit when broker Shutdown timed out on withheld receipt")
			}
			if elapsed < shutdownStopTimeout {
				t.Fatalf("shutdown elapsed %v < broker window %v", elapsed, shutdownStopTimeout)
			}
			if !handlerCleanedUp.Load() {
				t.Fatal("gateway exited before outstanding HTTP handler finished cleanup")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("gateway did not finish forced cleanup after withheld receipt")
		}

		<-reqDone
		assertNoLeak(t, errOut.String(), addrs[0], addrs[1], addrs[2], configPath, secretPath)
		for _, addr := range addrs {
			ln, err := net.Listen("tcp4", addr)
			if err != nil {
				t.Fatalf("listener %s not cleaned up after withheld receipt: %v", addr, err)
			}
			_ = ln.Close()
		}
	})

	// 3. Real HTTP listener close error during Shutdown is reported as runtime failure without leaking details.
	t.Run("real_http_shutdown_error", func(t *testing.T) {
		addrs, _ := reserveLoopbackAddrs(t)
		writeOwnerFile(t, configPath, 0o600, marshalValidConfig(addrs, secretPath))

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ready := make(chan struct{})
		done := make(chan int, 1)
		var errOut bytes.Buffer
		var bindIdx atomic.Int32

		go func() {
			done <- runWithEnv(ctx, []string{"-config", configPath, "-serve"}, &errOut, gatewayEnv{
				onListening: func() { close(ready) },
				listen: func(network, address string) (net.Listener, error) {
					ln, err := net.Listen(network, address)
					if err != nil {
						return nil, err
					}
					if bindIdx.Add(1) == 1 {
						return &failingCloseListener{Listener: ln}, nil
					}
					return ln, nil
				},
			})
		}()

		select {
		case <-ready:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for server startup")
		}
		// The admin server must have registered its listener with Serve.
		resp, err := newTestHTTPClient().Get("http://" + addrs[0] + "/readyz")
		if err != nil {
			t.Fatalf("wait for admin readiness: %v", err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || string(body) != `{"ok":true}` {
			t.Fatalf("admin readiness: HTTP %d, body %q, error %v", resp.StatusCode, body, err)
		}
		cancel()

		select {
		case code := <-done:
			if code == 0 {
				t.Fatal("expected nonzero exit on real HTTP listener close error")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for shutdown error exit")
		}
		assertNoLeak(t, errOut.String(), "synthetic-close-failure", addrs[0], configPath)
	})

	// 4. Runtime serve error reports nonzero generic exit and rolls down remaining listeners.
	t.Run("runtime_serve_error", func(t *testing.T) {
		addrs2, _ := reserveLoopbackAddrs(t)
		writeOwnerFile(t, configPath, 0o600, marshalValidConfig(addrs2, secretPath))
		var errOut bytes.Buffer
		callCount := 0
		code := runWithEnv(context.Background(), []string{"-config", configPath, "-serve"}, &errOut, gatewayEnv{
			listen: func(network, address string) (net.Listener, error) {
				ln, err := net.Listen(network, address)
				if err != nil {
					return nil, err
				}
				callCount++
				if callCount == 2 {
					return &failingAcceptListener{Listener: ln}, nil
				}
				return ln, nil
			},
		})
		if code == 0 {
			t.Fatal("expected nonzero exit on runtime Serve error")
		}
		assertNoLeak(t, errOut.String(), addrs2[0], addrs2[1], addrs2[2], "synthetic-accept-failure")
		for _, addr := range addrs2 {
			if conn, err := net.DialTimeout("tcp4", addr, 500*time.Millisecond); err == nil {
				_ = conn.Close()
				t.Fatalf("listener %s leaked after Serve failure", addr)
			}
		}
	})
}

func sendRawHTTP(t *testing.T, addr, rawReq string) (int, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write raw request to %s: %v", addr, err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read raw response from %s: %v", addr, err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read raw body from %s: %v", addr, err)
	}
	return resp.StatusCode, string(body)
}

func TestStartupCancellationAndRawRoutes(t *testing.T) {
	requireNonRoot(t)
	dir := cleanTempDir(t)
	secretPath := filepath.Join(dir, "broker.secret")
	configPath := filepath.Join(dir, "gateway.json")
	writeOwnerFile(t, secretPath, 0o400, []byte(testBrokerSecret+"\n"))

	// 1. Pre-canceled context must never bind or enter admission, and must roll back setup resources.
	t.Run("pre_canceled_context", func(t *testing.T) {
		addrs, _ := reserveLoopbackAddrs(t)
		writeOwnerFile(t, configPath, 0o600, marshalValidConfig(addrs, secretPath))

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		var (
			listenCalls    atomic.Int32
			listeningFired atomic.Bool
			shutdownCalled atomic.Bool
			stderr         bytes.Buffer
		)
		code := runWithEnv(ctx, []string{"-config", configPath, "-serve"}, &stderr, gatewayEnv{
			listen: func(network, address string) (net.Listener, error) {
				listenCalls.Add(1)
				return net.Listen(network, address)
			},
			onListening: func() { listeningFired.Store(true) },
			newStaffHandler: func(cfg managed.StaffTunnelConfig) (staffTunnelHandler, error) {
				h, err := managed.NewStaffTunnelHandler(cfg)
				if err != nil {
					return nil, err
				}
				return &spyStaffHandler{
					inner: h,
					onShutdown: func(sctx context.Context) error {
						shutdownCalled.Store(true)
						return h.Shutdown(sctx)
					},
				}, nil
			},
		})
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("pre-cancel code=%d stderr=%q, want 0 and empty", code, stderr.String())
		}
		if listenCalls.Load() != 0 {
			t.Fatalf("expected 0 listen calls on pre-canceled ctx, got %d", listenCalls.Load())
		}
		if listeningFired.Load() {
			t.Fatal("onListening must not fire on pre-canceled ctx")
		}
		if !shutdownCalled.Load() {
			t.Fatal("expected setup resources to be rolled back via Shutdown")
		}
	})

	// 2. Cancellation arriving during first bind or final bind rolls back all bound listeners before admission.
	for _, tc := range []struct {
		name         string
		cancelAtBind int32
	}{
		{"cancel_during_first_bind", 1},
		{"cancel_during_final_bind", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cancelAtBind := tc.cancelAtBind
			addrs, _ := reserveLoopbackAddrs(t)
			writeOwnerFile(t, configPath, 0o600, marshalValidConfig(addrs, secretPath))

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var (
				listenCalls    atomic.Int32
				listeningFired atomic.Bool
				shutdownCalled atomic.Bool
				stderr         bytes.Buffer
			)
			code := runWithEnv(ctx, []string{"-config", configPath, "-serve"}, &stderr, gatewayEnv{
				listen: func(network, address string) (net.Listener, error) {
					n := listenCalls.Add(1)
					ln, err := net.Listen(network, address)
					if n == cancelAtBind {
						cancel()
					}
					return ln, err
				},
				onListening: func() { listeningFired.Store(true) },
				newStaffHandler: func(cfg managed.StaffTunnelConfig) (staffTunnelHandler, error) {
					h, err := managed.NewStaffTunnelHandler(cfg)
					if err != nil {
						return nil, err
					}
					return &spyStaffHandler{
						inner: h,
						onShutdown: func(sctx context.Context) error {
							shutdownCalled.Store(true)
							return h.Shutdown(sctx)
						},
					}, nil
				},
			})
			if code != 0 || stderr.Len() != 0 {
				t.Fatalf("cancel-at-bind-%d code=%d stderr=%q", cancelAtBind, code, stderr.String())
			}
			if listenCalls.Load() != cancelAtBind {
				t.Fatalf("expected %d listen calls, got %d", cancelAtBind, listenCalls.Load())
			}
			if listeningFired.Load() {
				t.Fatalf("onListening fired despite cancellation at bind %d", cancelAtBind)
			}
			if !shutdownCalled.Load() {
				t.Fatal("expected setup resources to be rolled back on bind cancellation")
			}
			for i, addr := range addrs {
				ln, err := net.Listen("tcp4", addr)
				if err != nil {
					t.Fatalf("listener %d (%s) leaked after bind cancellation: %v", i, addr, err)
				}
				_ = ln.Close()
			}
		})
	}

	// 3. Raw HTTP route checks: automatic OPTIONS * disabled on all listeners; only exact intended routes answer.
	t.Run("raw_routes_and_options_star_disabled", func(t *testing.T) {
		addrs, _ := reserveLoopbackAddrs(t)
		writeOwnerFile(t, configPath, 0o600, marshalValidConfig(addrs, secretPath))

		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan struct{})
		done := make(chan int, 1)
		go func() {
			var stderr bytes.Buffer
			done <- runWithEnv(ctx, []string{"-config", configPath, "-serve"}, &stderr, gatewayEnv{
				onListening: func() { close(ready) },
			})
		}()
		select {
		case <-ready:
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("timed out waiting for gateway listeners")
		}
		defer func() {
			cancel()
			select {
			case code := <-done:
				if code != 0 {
					t.Fatalf("raw route gateway shutdown code = %d, want 0", code)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("timed out shutting down raw route gateway")
			}
		}()

		// OPTIONS * must never receive Go's automatic 200 OK on any listener.
		if status, _ := sendRawHTTP(t, addrs[0], "OPTIONS * HTTP/1.1\r\nHost: "+addrs[0]+"\r\nConnection: close\r\n\r\n"); status != http.StatusNotFound {
			t.Fatalf("admin OPTIONS * status = %d, want 404", status)
		}
		if status, _ := sendRawHTTP(t, addrs[1], "OPTIONS * HTTP/1.1\r\nHost: viewer.frontera.example\r\nConnection: close\r\n\r\n"); status != http.StatusMethodNotAllowed {
			t.Fatalf("viewer OPTIONS * status = %d, want 405", status)
		}
		if status, _ := sendRawHTTP(t, addrs[2], "OPTIONS * HTTP/1.1\r\nHost: host.frontera.example\r\nConnection: close\r\n\r\n"); status != http.StatusMethodNotAllowed {
			t.Fatalf("host OPTIONS * status = %d, want 405", status)
		}

		// Raw target variations on admin listener.
		if status, body := sendRawHTTP(t, addrs[0], "GET /readyz HTTP/1.1\r\nHost: "+addrs[0]+"\r\nConnection: close\r\n\r\n"); status != http.StatusOK || body != `{"ok":true}` {
			t.Fatalf("raw GET /readyz = (%d, %q), want (200, {\"ok\":true})", status, body)
		}
		for _, rawAdmin := range []struct {
			req  string
			want int
		}{
			{"OPTIONS /readyz HTTP/1.1\r\nHost: " + addrs[0] + "\r\nConnection: close\r\n\r\n", http.StatusMethodNotAllowed},
			{"OPTIONS /v2/milepost HTTP/1.1\r\nHost: " + addrs[0] + "\r\nConnection: close\r\n\r\n", http.StatusMethodNotAllowed},
			{"GET http://" + addrs[0] + "/readyz HTTP/1.1\r\nHost: " + addrs[0] + "\r\nConnection: close\r\n\r\n", http.StatusNotFound},
			{"GET /%72eadyz HTTP/1.1\r\nHost: " + addrs[0] + "\r\nConnection: close\r\n\r\n", http.StatusNotFound},
			{"GET //readyz HTTP/1.1\r\nHost: " + addrs[0] + "\r\nConnection: close\r\n\r\n", http.StatusNotFound},
		} {
			if status, _ := sendRawHTTP(t, addrs[0], rawAdmin.req); status != rawAdmin.want {
				t.Fatalf("raw admin %q status = %d, want %d", rawAdmin.req, status, rawAdmin.want)
			}
		}

		// Raw target variations on audience listeners.
		for _, aud := range []struct {
			addr string
			host string
		}{
			{addrs[1], "viewer.frontera.example"},
			{addrs[2], "host.frontera.example"},
		} {
			if status, _ := sendRawHTTP(t, aud.addr, "OPTIONS /frontera/v2/control HTTP/1.1\r\nHost: "+aud.host+"\r\nConnection: close\r\n\r\n"); status != http.StatusMethodNotAllowed {
				t.Fatalf("audience %s OPTIONS /frontera/v2/control = %d, want 405", aud.addr, status)
			}
			if status, _ := sendRawHTTP(t, aud.addr, "GET * HTTP/1.1\r\nHost: "+aud.host+"\r\nConnection: close\r\n\r\n"); status != http.StatusNotFound {
				t.Fatalf("audience %s GET * = %d, want 404", aud.addr, status)
			}
		}
	})
}

type failingCloseListener struct {
	net.Listener
	closed atomic.Bool
}

func (f *failingCloseListener) Close() error {
	_ = f.Listener.Close()
	if f.closed.CompareAndSwap(false, true) {
		return errors.New("synthetic-close-failure")
	}
	return net.ErrClosed
}

type failingAcceptListener struct {
	net.Listener
}

func (f *failingAcceptListener) Accept() (net.Conn, error) {
	return nil, errors.New("synthetic-accept-failure")
}
