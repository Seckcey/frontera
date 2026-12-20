//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Seckcey/frontera/server/internal/managed"
	"github.com/Seckcey/frontera/server/internal/tunnel"
	"golang.org/x/sys/unix"
)

const (
	fixedHostOrigin        = "https://frontera-host.invalid"
	maxConfigFileBytes     = 8 << 10
	maxSecretFileBytes     = 128
	secretHexLen           = 64
	httpMaxHeaderBytes     = 8 << 10
	httpReadHeaderTimeout  = 5 * time.Second
	httpReadTimeout        = 10 * time.Second
	httpWriteTimeout       = 10 * time.Second
	httpIdleTimeout        = 30 * time.Second
	shutdownStopTimeout    = 3500 * time.Millisecond
	terminalControlTimeout = 1250 * time.Millisecond
	httpTerminateTimeout   = 500 * time.Millisecond
)

var (
	errInvalidArgs   = errors.New("args")
	errInvalidFile   = errors.New("file")
	errInvalidConfig = errors.New("config")
	errInvalidSecret = errors.New("secret")
	errSetup         = errors.New("setup")
	errListen        = errors.New("listen")

	_ func(managed.StaffTunnelConfig) (*managed.StaffTunnelHandler, error) = managed.NewStaffTunnelHandler
	_ staffTunnelHandler                                                   = (*managed.StaffTunnelHandler)(nil)
)

type staffTunnelHandler interface {
	http.Handler
	Shutdown(context.Context) error
}

type gatewayEnv struct {
	getuid          func() int
	geteuid         func() int
	listen          func(network, address string) (net.Listener, error)
	newStaffHandler func(managed.StaffTunnelConfig) (staffTunnelHandler, error)
	onListening     func()
}

type cliCommand struct {
	configPath string
	serve      bool
}

type gatewayConfig struct {
	dynamicFleet      bool
	adminListen       string
	viewerListen      string
	hostListen        string
	viewerOrigin      string
	viewerHost        string
	hostSocketTarget  string
	hostTargetHost    string
	secretFile        string
	tenantID          int64
	clientID          int64
	agentID           int64
	staffUserID       int64
	additionalDevices []managed.Destination
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stderr))
}

func run(ctx context.Context, args []string, stderr io.Writer) int {
	return runWithEnv(ctx, args, stderr, gatewayEnv{})
}

func runWithEnv(ctx context.Context, args []string, stderr io.Writer, env gatewayEnv) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if env.getuid == nil {
		env.getuid = os.Getuid
	}
	if env.geteuid == nil {
		env.geteuid = os.Geteuid
	}
	if env.listen == nil {
		env.listen = net.Listen
	}
	if env.newStaffHandler == nil {
		env.newStaffHandler = func(cfg managed.StaffTunnelConfig) (staffTunnelHandler, error) {
			h, err := managed.NewStaffTunnelHandler(cfg)
			if err != nil || h == nil {
				return nil, errSetup
			}
			return h, nil
		}
	}

	fail := func(msg string) int {
		_, _ = io.WriteString(stderr, "frontera-gateway: "+msg+"\n")
		return 1
	}

	uid, euid := env.getuid(), env.geteuid()
	if uid <= 0 || euid <= 0 || uid != euid {
		return fail("unprivileged user required")
	}

	cmd, err := parseCLIArgs(args)
	if err != nil {
		return fail("invalid arguments")
	}

	configData, configStat, err := readSecureFile(cmd.configPath, uint32(euid), maxConfigFileBytes)
	if err != nil {
		return fail("invalid configuration")
	}
	cfg, err := decodeGatewayConfig(configData, cmd.configPath)
	clear(configData)
	if err != nil {
		return fail("invalid configuration")
	}

	secretData, secretStat, err := readSecureFile(cfg.secretFile, uint32(euid), maxSecretFileBytes)
	if err != nil {
		return fail("invalid secret")
	}
	if secretStat.Dev == configStat.Dev && secretStat.Ino == configStat.Ino {
		clear(secretData)
		return fail("invalid configuration")
	}
	secret, err := parseBrokerSecret(secretData)
	clear(secretData)
	if err != nil {
		return fail("invalid secret")
	}

	authority, err := tunnel.NewAuthority()
	if err != nil || authority == nil {
		return fail("setup failed")
	}
	relay := tunnel.NewRelay()
	if relay == nil {
		return fail("setup failed")
	}

	staffConfig := managed.StaffTunnelConfig{
		Secret: secret,
		Scope: managed.MilepostScope{
			Destination: managed.Destination{
				TenantID: cfg.tenantID,
				ClientID: cfg.clientID,
				AgentID:  cfg.agentID,
			},
			StaffID: managed.StaffID(cfg.staffUserID),
		},
		Authority:        authority,
		Relay:            relay,
		ViewerOrigin:     cfg.viewerOrigin,
		HostOrigin:       fixedHostOrigin,
		HostSocketTarget: cfg.hostSocketTarget,
	}
	var staffHandler staffTunnelHandler
	if cfg.dynamicFleet {
		staffHandler, err = managed.NewDynamicFleet(staffConfig)
	} else if len(cfg.additionalDevices) == 0 {
		staffHandler, err = env.newStaffHandler(staffConfig)
	} else {
		staffHandler, err = managed.NewStaffTunnelFleet(staffConfig, cfg.additionalDevices)
	}
	if err != nil || staffHandler == nil {
		_ = relay.Close()
		return fail("setup failed")
	}

	cleanupSetup := func() error {
		stopCtx, cancel := context.WithTimeout(context.Background(), shutdownStopTimeout)
		defer cancel()
		errShutdown := staffHandler.Shutdown(stopCtx)
		errRelay := relay.Close()
		return errors.Join(errShutdown, errRelay)
	}

	viewerTunnel, err := tunnel.NewHandler(tunnel.HandlerConfig{
		Relay:  relay,
		Role:   tunnel.RoleViewer,
		Host:   cfg.viewerHost,
		Origin: cfg.viewerOrigin,
	})
	if err != nil || viewerTunnel == nil {
		_ = cleanupSetup()
		return fail("setup failed")
	}
	hostTunnel, err := tunnel.NewHandler(tunnel.HandlerConfig{
		Relay:  relay,
		Role:   tunnel.RoleHost,
		Host:   cfg.hostTargetHost,
		Origin: fixedHostOrigin,
	})
	if err != nil || hostTunnel == nil {
		_ = cleanupSetup()
		return fail("setup failed")
	}

	var draining atomic.Bool
	adminHandler := newAdminHandler(staffHandler, &draining)
	viewerHandler := newAudienceGate(viewerTunnel, &draining)
	if fleet, ok := staffHandler.(*managed.DynamicFleet); ok {
		hostTunnel = fleet.HostHandler(hostTunnel, cfg.hostTargetHost)
	}
	hostHandler := newAudienceGate(hostTunnel, &draining)

	if !cmd.serve {
		if cleanupSetup() != nil {
			return fail("setup failed")
		}
		return 0
	}

	if ctx.Err() != nil {
		if cleanupSetup() != nil {
			return fail("runtime failure")
		}
		return 0
	}

	listeners, rollbackErr, err := prebindListeners(ctx, env.listen, [3]string{cfg.adminListen, cfg.viewerListen, cfg.hostListen})
	if err != nil {
		cleanupErr := cleanupSetup()
		if errors.Is(err, errListen) {
			return fail("listen failed")
		}
		if rollbackErr != nil || cleanupErr != nil {
			return fail("runtime failure")
		}
		return 0
	}

	httpBaseCtx, cancelHTTP := context.WithCancel(context.Background())
	defer cancelHTTP()

	var tracker handlerTracker
	servers := [3]*http.Server{
		newHTTPServer(tracker.wrap(adminHandler), httpBaseCtx),
		newHTTPServer(tracker.wrap(viewerHandler), httpBaseCtx),
		newHTTPServer(tracker.wrap(hostHandler), httpBaseCtx),
	}

	if ctx.Err() != nil {
		closeErr := closeListenerSet(listeners[:])
		if cleanupErr := cleanupSetup(); closeErr != nil || cleanupErr != nil {
			return fail("runtime failure")
		}
		return 0
	}

	serveErrCh := make(chan error, len(servers))
	var serveWG sync.WaitGroup
	for i, srv := range servers {
		ln := listeners[i]
		serveWG.Add(1)
		go func(s *http.Server, l net.Listener) {
			defer serveWG.Done()
			if err := s.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				serveErrCh <- err
			}
		}(srv, ln)
	}

	if ctx.Err() == nil && env.onListening != nil {
		env.onListening()
	}

	var runtimeErr error
	select {
	case <-ctx.Done():
	case err := <-serveErrCh:
		runtimeErr = err
	}

	draining.Store(true)

	stopCtx, cancelStop := context.WithTimeout(context.Background(), shutdownStopTimeout)
	shutdownErr := staffHandler.Shutdown(stopCtx)
	cancelStop()

	controlDrainCtx, cancelControlDrain := context.WithTimeout(context.Background(), terminalControlTimeout)
	relay.DrainTerminalControls(controlDrainCtx)
	cancelControlDrain()

	httpDrainCtx, cancelDrain := context.WithTimeout(context.Background(), httpTerminateTimeout)
	var (
		httpErrMu sync.Mutex
		httpErr   error
		closeWG   sync.WaitGroup
	)
	recordHTTPErr := func(err error) {
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return
		}
		httpErrMu.Lock()
		httpErr = errors.Join(httpErr, err)
		httpErrMu.Unlock()
	}
	for _, srv := range servers {
		closeWG.Add(1)
		go func(s *http.Server) {
			defer closeWG.Done()
			err := s.Shutdown(httpDrainCtx)
			if err != nil && !(httpDrainCtx.Err() != nil && errors.Is(err, httpDrainCtx.Err())) {
				recordHTTPErr(err)
			}
		}(srv)
	}
	closeWG.Wait()
	cancelDrain()

	cancelHTTP()
	for _, srv := range servers {
		recordHTTPErr(srv.Close())
	}

	relayErr := relay.Close()
	serveWG.Wait()
	close(serveErrCh)
	tracker.closeAndWait()

	for err := range serveErrCh {
		if runtimeErr == nil {
			runtimeErr = err
		}
	}

	if runtimeErr != nil || shutdownErr != nil || httpErr != nil || relayErr != nil {
		return fail("runtime failure")
	}
	return 0
}

func parseCLIArgs(args []string) (cliCommand, error) {
	var cmd cliCommand
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			return cliCommand{}, errInvalidArgs
		}
		name, value, inline := strings.Cut(arg, "=")
		switch name {
		case "-config", "--config":
			if cmd.configPath != "" {
				return cliCommand{}, errInvalidArgs
			}
			if !inline {
				i++
				if i >= len(args) {
					return cliCommand{}, errInvalidArgs
				}
				value = args[i]
			}
			if !isCleanAbsPath(value) {
				return cliCommand{}, errInvalidArgs
			}
			cmd.configPath = value
		case "-serve", "--serve":
			if cmd.serve || inline {
				return cliCommand{}, errInvalidArgs
			}
			cmd.serve = true
		default:
			return cliCommand{}, errInvalidArgs
		}
	}
	if cmd.configPath == "" {
		return cliCommand{}, errInvalidArgs
	}
	return cmd, nil
}

func isCleanAbsPath(p string) bool {
	if p == "" || p == "/" || !strings.HasPrefix(p, "/") || !utf8.ValidString(p) {
		return false
	}
	for _, r := range p {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return false
		}
	}
	for _, part := range strings.Split(p[1:], "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return filepath.IsAbs(p) && filepath.Clean(p) == p
}

func splitCleanAbsPath(path string) (string, string, bool) {
	if !isCleanAbsPath(path) {
		return "", "", false
	}
	slash := strings.LastIndexByte(path, '/')
	if slash < 0 || slash == len(path)-1 {
		return "", "", false
	}
	dirPath := path[:slash]
	if dirPath == "" {
		dirPath = "/"
	}
	leaf := path[slash+1:]
	if leaf == "" || leaf == "." || leaf == ".." {
		return "", "", false
	}
	return dirPath, leaf, true
}

func openPathOpenat2(dirPath, leaf string) (int, int, error) {
	dirFD, err := unix.Openat2(unix.AT_FDCWD, dirPath, &unix.OpenHow{
		Flags:   uint64(unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW),
		Resolve: uint64(unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS),
	})
	if err != nil {
		return -1, -1, err
	}
	pathFD, err := unix.Openat2(dirFD, leaf, &unix.OpenHow{
		Flags:   uint64(unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW),
		Resolve: uint64(unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_BENEATH),
	})
	if err != nil {
		_ = unix.Close(dirFD)
		return -1, -1, err
	}
	return dirFD, pathFD, nil
}

func openPathWalk(dirPath, leaf string) (int, int, error) {
	dirFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, -1, errInvalidFile
	}
	if dirPath != "/" {
		for _, part := range strings.Split(dirPath[1:], "/") {
			if part == "" || part == "." || part == ".." {
				_ = unix.Close(dirFD)
				return -1, -1, errInvalidFile
			}
			nextFD, err := unix.Openat(dirFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			_ = unix.Close(dirFD)
			if err != nil {
				return -1, -1, errInvalidFile
			}
			dirFD = nextFD
		}
	}
	pathFD, err := unix.Openat(dirFD, leaf, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		_ = unix.Close(dirFD)
		return -1, -1, errInvalidFile
	}
	return dirFD, pathFD, nil
}

func isValidProtectedStat(st unix.Stat_t, uid uint32, maxBytes int64) bool {
	perm := st.Mode & 0o7777
	return st.Mode&unix.S_IFMT == unix.S_IFREG &&
		(perm == 0o400 || perm == 0o600) &&
		st.Uid == uid &&
		st.Nlink == 1 &&
		st.Size > 0 && st.Size <= maxBytes
}

func sameProtectedStat(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev &&
		a.Ino == b.Ino &&
		a.Mode == b.Mode &&
		a.Nlink == b.Nlink &&
		a.Uid == b.Uid &&
		a.Gid == b.Gid &&
		a.Size == b.Size &&
		a.Mtim == b.Mtim &&
		a.Ctim == b.Ctim
}

func openSameInodeForRead(dirFD int, leaf string, pathFD int, expected unix.Stat_t) (int, error) {
	procPath := "/proc/self/fd/" + strconv.Itoa(pathFD)
	if dataFD, err := unix.Open(procPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0); err == nil {
		return dataFD, nil
	}
	var check unix.Stat_t
	if err := unix.Fstatat(dirFD, leaf, &check, unix.AT_SYMLINK_NOFOLLOW); err != nil || !sameProtectedStat(expected, check) {
		return -1, errInvalidFile
	}
	dataFD, err := unix.Openat(dirFD, leaf, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, errInvalidFile
	}
	return dataFD, nil
}

func readAllBoundedFD(fd int, expectedSize int64) ([]byte, error) {
	buf := make([]byte, expectedSize+1)
	var total int
	for total < len(buf) {
		n, err := unix.Read(fd, buf[total:])
		if n > 0 {
			total += n
		}
		if err == nil {
			if n == 0 {
				break
			}
			continue
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		clear(buf)
		return nil, errInvalidFile
	}
	if int64(total) != expectedSize {
		clear(buf)
		return nil, errInvalidFile
	}
	return buf[:total], nil
}

func readSecureFile(path string, uid uint32, maxBytes int64) ([]byte, unix.Stat_t, error) {
	return readSecureFileWith(path, uid, maxBytes, true)
}

func readSecureFileWith(path string, uid uint32, maxBytes int64, allowOpenat2 bool) ([]byte, unix.Stat_t, error) {
	dirPath, leaf, ok := splitCleanAbsPath(path)
	if !ok || maxBytes <= 0 {
		return nil, unix.Stat_t{}, errInvalidFile
	}
	var (
		dirFD, pathFD int
		err           error
	)
	if allowOpenat2 {
		dirFD, pathFD, err = openPathOpenat2(dirPath, leaf)
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
			dirFD, pathFD, err = openPathWalk(dirPath, leaf)
		}
	} else {
		dirFD, pathFD, err = openPathWalk(dirPath, leaf)
	}
	if err != nil {
		return nil, unix.Stat_t{}, errInvalidFile
	}
	defer func() { _ = unix.Close(dirFD) }()

	var before, entryBefore unix.Stat_t
	if err := unix.Fstat(pathFD, &before); err != nil || !isValidProtectedStat(before, uid, maxBytes) {
		_ = unix.Close(pathFD)
		return nil, unix.Stat_t{}, errInvalidFile
	}
	if err := unix.Fstatat(dirFD, leaf, &entryBefore, unix.AT_SYMLINK_NOFOLLOW); err != nil || !sameProtectedStat(before, entryBefore) {
		_ = unix.Close(pathFD)
		return nil, unix.Stat_t{}, errInvalidFile
	}

	dataFD, err := openSameInodeForRead(dirFD, leaf, pathFD, before)
	_ = unix.Close(pathFD)
	if err != nil {
		return nil, unix.Stat_t{}, errInvalidFile
	}
	defer func() { _ = unix.Close(dataFD) }()

	var afterOpen unix.Stat_t
	if err := unix.Fstat(dataFD, &afterOpen); err != nil || !isValidProtectedStat(afterOpen, uid, maxBytes) || !sameProtectedStat(before, afterOpen) {
		return nil, unix.Stat_t{}, errInvalidFile
	}

	data, err := readAllBoundedFD(dataFD, before.Size)
	if err != nil {
		return nil, unix.Stat_t{}, errInvalidFile
	}

	var afterRead, entryAfter unix.Stat_t
	if err := unix.Fstat(dataFD, &afterRead); err != nil || !sameProtectedStat(before, afterRead) {
		clear(data)
		return nil, unix.Stat_t{}, errInvalidFile
	}
	if err := unix.Fstatat(dirFD, leaf, &entryAfter, unix.AT_SYMLINK_NOFOLLOW); err != nil || !sameProtectedStat(before, entryAfter) {
		clear(data)
		return nil, unix.Stat_t{}, errInvalidFile
	}
	return data, before, nil
}

func parseHexUint16(data []byte, offset int) (uint16, bool) {
	if offset < 0 || offset+4 > len(data) {
		return 0, false
	}
	var v uint16
	for j := range 4 {
		b := data[offset+j]
		var nib uint16
		switch {
		case b >= '0' && b <= '9':
			nib = uint16(b - '0')
		case b >= 'a' && b <= 'f':
			nib = uint16(b-'a') + 10
		case b >= 'A' && b <= 'F':
			nib = uint16(b-'A') + 10
		default:
			return 0, false
		}
		v = (v << 4) | nib
	}
	return v, true
}

func hasValidJSONStrings(data []byte) bool {
	inString := false
	for i := 0; i < len(data); i++ {
		b := data[i]
		if !inString {
			if b == '"' {
				inString = true
			}
			continue
		}
		if b == '"' {
			inString = false
			continue
		}
		if b < 0x20 {
			return false
		}
		if b != '\\' {
			continue
		}
		i++
		if i >= len(data) {
			return false
		}
		switch data[i] {
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
		case 'u':
			u1, ok := parseHexUint16(data, i+1)
			if !ok {
				return false
			}
			i += 4
			if u1 >= 0xd800 && u1 <= 0xdfff {
				if u1 >= 0xdc00 || i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
					return false
				}
				u2, ok := parseHexUint16(data, i+3)
				if !ok || u2 < 0xdc00 || u2 > 0xdfff {
					return false
				}
				i += 6
			}
		default:
			return false
		}
	}
	return !inString
}

func decodeGatewayConfig(data []byte, configPath string) (gatewayConfig, error) {
	if len(data) == 0 || len(data) > maxConfigFileBytes || !utf8.Valid(data) ||
		bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}) || !hasValidJSONStrings(data) {
		return gatewayConfig{}, errInvalidConfig
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return gatewayConfig{}, errInvalidConfig
	}

	var cfg gatewayConfig
	seen := make(map[string]bool, 10)
	for dec.More() {
		keyTok, err := dec.Token()
		key, ok := keyTok.(string)
		if err != nil || !ok || seen[key] {
			return gatewayConfig{}, errInvalidConfig
		}
		if key == "additional_devices" {
			if cfg.additionalDevices != nil {
				return gatewayConfig{}, errInvalidConfig
			}
			cfg.additionalDevices, err = readAdditionalDevices(dec)
			if err != nil {
				return gatewayConfig{}, errInvalidConfig
			}
			continue
		}
		seen[key] = true

		valTok, err := dec.Token()
		if err != nil || valTok == nil {
			return gatewayConfig{}, errInvalidConfig
		}
		if _, isDelim := valTok.(json.Delim); isDelim {
			return gatewayConfig{}, errInvalidConfig
		}

		readString := func(dst *string) bool {
			s, ok := valTok.(string)
			if !ok || s == "" {
				return false
			}
			*dst = s
			return true
		}
		readPositiveID := func(dst *int64) bool {
			n, ok := valTok.(json.Number)
			if !ok {
				return false
			}
			v, err := parsePositiveInt64(string(n))
			if err != nil {
				return false
			}
			*dst = v
			return true
		}

		var valid bool
		switch key {
		case "admin_listen":
			valid = readString(&cfg.adminListen)
		case "viewer_listen":
			valid = readString(&cfg.viewerListen)
		case "host_listen":
			valid = readString(&cfg.hostListen)
		case "viewer_origin":
			valid = readString(&cfg.viewerOrigin)
		case "host_socket_target":
			valid = readString(&cfg.hostSocketTarget)
		case "secret_file":
			valid = readString(&cfg.secretFile)
		case "tenant_id":
			valid = readPositiveID(&cfg.tenantID)
		case "client_id":
			valid = readPositiveID(&cfg.clientID)
		case "agent_id":
			valid = readPositiveID(&cfg.agentID)
		case "dynamic_fleet":
			cfg.dynamicFleet, valid = valTok.(bool)
		case "staff_user_id":
			valid = readPositiveID(&cfg.staffUserID)
		default:
			return gatewayConfig{}, errInvalidConfig
		}
		if !valid {
			return gatewayConfig{}, errInvalidConfig
		}
	}

	endTok, err := dec.Token()
	if err != nil || endTok != json.Delim('}') {
		return gatewayConfig{}, errInvalidConfig
	}
	if int(dec.InputOffset()) > len(data) || len(bytes.TrimLeft(data[dec.InputOffset():], " \t\r\n")) != 0 {
		return gatewayConfig{}, errInvalidConfig
	}
	if _, err := dec.Token(); err != io.EOF {
		return gatewayConfig{}, errInvalidConfig
	}
	delete(seen, "dynamic_fleet")
	if len(seen) != 10 || (cfg.dynamicFleet && len(cfg.additionalDevices) != 0) {
		return gatewayConfig{}, errInvalidConfig
	}

	ids := map[int64]bool{cfg.agentID: true}
	for i, d := range cfg.additionalDevices {
		if ids[d.AgentID] {
			return gatewayConfig{}, errInvalidConfig
		}
		ids[d.AgentID] = true
		cfg.additionalDevices[i].TenantID = cfg.tenantID
	}

	adminPort, okAdmin := parseCanonicalLoopbackListen(cfg.adminListen)
	viewerListenPort, okViewer := parseCanonicalLoopbackListen(cfg.viewerListen)
	hostListenPort, okHost := parseCanonicalLoopbackListen(cfg.hostListen)
	if !okAdmin || !okViewer || !okHost {
		return gatewayConfig{}, errInvalidConfig
	}
	if adminPort == viewerListenPort || adminPort == hostListenPort || viewerListenPort == hostListenPort {
		return gatewayConfig{}, errInvalidConfig
	}

	viewerAuthority, viewerPort, err := parseCanonicalOrigin(cfg.viewerOrigin, "https")
	if err != nil {
		return gatewayConfig{}, errInvalidConfig
	}
	hostAuthority, hostPort, err := parseCanonicalOrigin(cfg.hostSocketTarget, "wss")
	if err != nil {
		return gatewayConfig{}, errInvalidConfig
	}
	viewerName, _, _ := strings.Cut(viewerAuthority, ":")
	hostName, _, _ := strings.Cut(hostAuthority, ":")
	hasSyntheticLoopback := viewerName == "127.0.0.1" || hostName == "127.0.0.1"
	if (hasSyntheticLoopback && viewerPort == hostPort) ||
		(!hasSyntheticLoopback && viewerName == hostName) ||
		portCollidesWithListeners(viewerPort, adminPort, viewerListenPort, hostListenPort) ||
		portCollidesWithListeners(hostPort, adminPort, viewerListenPort, hostListenPort) {
		return gatewayConfig{}, errInvalidConfig
	}
	cfg.viewerHost = viewerAuthority
	cfg.hostTargetHost = hostAuthority

	if !isCleanAbsPath(cfg.secretFile) || cfg.secretFile == configPath {
		return gatewayConfig{}, errInvalidConfig
	}
	return cfg, nil
}

func portCollidesWithListeners(port, adminPort, viewerPort, hostPort int) bool {
	return port == adminPort || port == viewerPort || port == hostPort
}

// An additional device inherits the primary tenant and staff user. Reject repeated
// fields and noncanonical integer IDs just as the top-level decoder does.
func readAdditionalDevices(dec *json.Decoder) ([]managed.Destination, error) {
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return nil, errInvalidConfig
	}
	devices := []managed.Destination{}
	for dec.More() {
		if len(devices) >= managed.MaxAdditionalDevices {
			return nil, errInvalidConfig
		}
		if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
			return nil, errInvalidConfig
		}
		var d managed.Destination
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return nil, errInvalidConfig
			}
			val, err := dec.Token()
			number, ok := val.(json.Number)
			if err != nil || !ok {
				return nil, errInvalidConfig
			}
			id, err := parsePositiveInt64(string(number))
			if err != nil {
				return nil, errInvalidConfig
			}
			switch {
			case key == "client_id" && d.ClientID == 0:
				d.ClientID = id
			case key == "agent_id" && d.AgentID == 0:
				d.AgentID = id
			default:
				return nil, errInvalidConfig
			}
		}
		if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || d.ClientID == 0 || d.AgentID == 0 {
			return nil, errInvalidConfig
		}
		devices = append(devices, d)
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim(']') {
		return nil, errInvalidConfig
	}
	return devices, nil
}

func parsePositiveInt64(s string) (int64, error) {
	if len(s) == 0 || s[0] < '1' || s[0] > '9' {
		return 0, errInvalidConfig
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errInvalidConfig
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0, errInvalidConfig
	}
	return v, nil
}

func parseCanonicalPort(s string) (int, bool) {
	if len(s) == 0 || len(s) > 5 || s[0] < '1' || s[0] > '9' {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

func parseCanonicalLoopbackListen(s string) (int, bool) {
	portStr, ok := strings.CutPrefix(s, "127.0.0.1:")
	if !ok {
		return 0, false
	}
	port, ok := parseCanonicalPort(portStr)
	if !ok || port < 1024 {
		return 0, false
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.String() != s {
		return 0, false
	}
	return port, true
}

func parseCanonicalOrigin(raw, scheme string) (string, int, error) {
	if scheme != "https" && scheme != "wss" {
		return "", 0, errInvalidConfig
	}
	rest, ok := strings.CutPrefix(raw, scheme+"://")
	if !ok || rest == "" {
		return "", 0, errInvalidConfig
	}
	for i := 0; i < len(rest); i++ {
		b := rest[i]
		if b <= ' ' || b >= 0x7f {
			return "", 0, errInvalidConfig
		}
		switch b {
		case '/', '\\', '?', '#', '@', '%', '[', ']':
			return "", 0, errInvalidConfig
		}
	}

	var hostPart, portPart string
	switch strings.Count(rest, ":") {
	case 0:
		hostPart = rest
	case 1:
		var hasColon bool
		hostPart, portPart, hasColon = strings.Cut(rest, ":")
		if !hasColon || hostPart == "" || portPart == "" {
			return "", 0, errInvalidConfig
		}
	default:
		return "", 0, errInvalidConfig
	}

	if hostPart == "127.0.0.1" {
		port, ok := parseCanonicalLoopbackListen(rest)
		if !ok {
			return "", 0, errInvalidConfig
		}
		return rest, port, nil
	}

	if !isValidOriginDNSHost(hostPart) {
		return "", 0, errInvalidConfig
	}
	port := 443
	if portPart != "" {
		var ok bool
		port, ok = parseCanonicalPort(portPart)
		if !ok || port == 443 {
			return "", 0, errInvalidConfig
		}
	}
	return rest, port, nil
}

func isValidOriginDNSHost(host string) bool {
	if host == "" || len(host) > 253 || strings.IndexByte(host, '.') == -1 {
		return false
	}
	if host == "staff.frontera.internal" || host == "admin.frontera.internal" {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if strings.Contains(label, "xn--") {
			return false
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	if len(last) < 2 || len(last) > 63 || last == "invalid" || last == "localhost" {
		return false
	}
	for i := 0; i < len(last); i++ {
		if last[i] < 'a' || last[i] > 'z' {
			return false
		}
	}
	return true
}

func parseBrokerSecret(raw []byte) (string, error) {
	if len(raw) == secretHexLen+1 && raw[secretHexLen] == '\n' {
		raw = raw[:secretHexLen]
	}
	if len(raw) != secretHexLen {
		return "", errInvalidSecret
	}
	allZero := true
	for _, b := range raw {
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return "", errInvalidSecret
		}
		if b != '0' {
			allZero = false
		}
	}
	if allZero {
		return "", errInvalidSecret
	}
	return string(raw), nil
}

func closeListenerSet(listeners []net.Listener) error {
	var closeErr error
	for _, ln := range listeners {
		if ln == nil {
			continue
		}
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			closeErr = errors.Join(closeErr, err)
		}
	}
	return closeErr
}

func prebindListeners(ctx context.Context, listenFn func(string, string) (net.Listener, error), addrs [3]string) ([3]net.Listener, error, error) {
	var listeners [3]net.Listener
	for i, addr := range addrs {
		if err := ctx.Err(); err != nil {
			return [3]net.Listener{}, closeListenerSet(listeners[:i]), err
		}
		ln, err := listenFn("tcp4", addr)
		if err != nil || ln == nil {
			if ln != nil {
				_ = ln.Close()
			}
			_ = closeListenerSet(listeners[:i])
			return [3]net.Listener{}, nil, errListen
		}
		if ln.Addr() == nil || ln.Addr().String() != addr {
			_ = ln.Close()
			_ = closeListenerSet(listeners[:i])
			return [3]net.Listener{}, nil, errListen
		}
		listeners[i] = ln
	}
	if err := ctx.Err(); err != nil {
		return [3]net.Listener{}, closeListenerSet(listeners[:]), err
	}
	return listeners, nil, nil
}

type handlerTracker struct {
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func (t *handlerTracker) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		t.wg.Add(1)
		t.mu.Unlock()
		defer t.wg.Done()
		next.ServeHTTP(w, r)
	})
}

func (t *handlerTracker) closeAndWait() {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	t.wg.Wait()
}

func newHTTPServer(handler http.Handler, baseCtx context.Context) *http.Server {
	return &http.Server{
		Handler:                      handler,
		DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout:            httpReadHeaderTimeout,
		ReadTimeout:                  httpReadTimeout,
		WriteTimeout:                 httpWriteTimeout,
		IdleTimeout:                  httpIdleTimeout,
		MaxHeaderBytes:               httpMaxHeaderBytes,
		ErrorLog:                     log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context {
			return baseCtx
		},
	}
}

func newAudienceGate(next http.Handler, draining *atomic.Bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if draining.Load() {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func newAdminHandler(staffHandler http.Handler, draining *atomic.Bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		if !isLoopbackRemoteAddr(r.RemoteAddr) || hasForbiddenAdminHeader(r.Header) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL == nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawFragment != "" ||
			strings.Contains(r.RequestURI, "?") || strings.Contains(r.RequestURI, "#") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		path := r.URL.Path
		if (r.RequestURI != "" && r.RequestURI != path) || (r.URL.RawPath != "" && r.URL.RawPath != path) {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		switch path {
		case "/readyz":
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if r.ContentLength != 0 || len(r.TransferEncoding) > 0 || len(r.Trailer) > 0 || (r.Body != nil && r.Body != http.NoBody) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			capacity, dynamic := staffHandler.(interface{ Ready() bool })
			if draining.Load() || (dynamic && !capacity.Ready()) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"ok":true}`)
		case "/v2/milepost":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if draining.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			staffHandler.ServeHTTP(w, r)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	host, port, err := net.SplitHostPort(remoteAddr)
	if err != nil || host == "" || port == "" {
		return false
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Zone() == "" && addr.Unmap().IsLoopback()
}

func hasForbiddenAdminHeader(h http.Header) bool {
	for k := range h {
		lk := strings.ToLower(k)
		switch lk {
		case "cookie", "cookie2", "set-cookie",
			"proxy-authorization",
			"forwarded", "x-forwarded", "x-real-ip", "via",
			"x-client-ip", "true-client-ip", "cf-connecting-ip", "fastly-client-ip",
			"x-original-host", "x-original-url", "x-original-uri", "x-rewrite-url":
			return true
		}
		if strings.HasPrefix(lk, "x-forwarded-") {
			return true
		}
	}
	return false
}
