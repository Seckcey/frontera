package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode/utf8"
)

const (
	pilotFileFlag  = "pilot-file"
	pilotFileLimit = 8 << 10
)

var (
	errPilotFileArgs = errors.New("arguments")
	errPilotFileRead = errors.New("profile-file")
	errPilotFileJSON = errors.New("profile-json")
	pilotJSONString  = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
)

type pilotFileCommand struct {
	path, web string
	activate  bool
}

// Identify file mode before the ordinary flag parser can echo mixed arguments.
func requestsPilotFile(args []string) bool {
	for _, arg := range args {
		name, _, _ := strings.Cut(arg, "=")
		if strings.HasPrefix(name, "-") && strings.TrimLeft(name, "-") == pilotFileFlag {
			return true
		}
	}
	return false
}

func parsePilotFileArgs(args []string) (pilotFileCommand, error) {
	var cmd pilotFileCommand
	for i := 0; i < len(args); i++ {
		name, value, inline := strings.Cut(args[i], "=")
		var target *string
		switch name {
		case "-" + pilotFileFlag, "--" + pilotFileFlag:
			target = &cmd.path
		case "-web", "--web":
			target = &cmd.web
		case "-pilot", "--pilot":
			if cmd.activate || inline {
				return pilotFileCommand{}, errPilotFileArgs
			}
			cmd.activate = true
			continue
		default:
			return pilotFileCommand{}, errPilotFileArgs
		}
		if *target != "" {
			return pilotFileCommand{}, errPilotFileArgs
		}
		if !inline {
			i++
			if i == len(args) {
				return pilotFileCommand{}, errPilotFileArgs
			}
			value = args[i]
		}
		if !absolutePilotPath(value) {
			return pilotFileCommand{}, errPilotFileArgs
		}
		*target = value
	}
	if cmd.path == "" || cmd.web == "" {
		return pilotFileCommand{}, errPilotFileArgs
	}
	return cmd, nil
}

func absolutePilotPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && utf8.ValidString(path) && !strings.ContainsRune(path, 0)
}

func canonicalPilotPath(path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && resolved == path
}

func pilotPathWithin(path, root string) bool {
	relative, err := filepath.Rel(root, path)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func literalPilotKeys(data []byte) bool {
	// The JSON decoder compares decoded keys. Check their literal spellings as well.
	for _, indexes := range pilotJSONString.FindAllIndex(data, -1) {
		after := bytes.TrimLeft(data[indexes[1]:], " \t\r\n")
		if len(after) > 0 && after[0] == ':' && bytes.IndexByte(data[indexes[0]:indexes[1]], '\\') != -1 {
			return false
		}
	}
	return true
}

func decodePilotFile(data []byte) (pilotOptions, error) {
	if len(data) > pilotFileLimit || !utf8.Valid(data) {
		return pilotOptions{}, errPilotFileJSON
	}
	fields, err := readObject(bytes.NewReader(data))
	if err != nil || !literalPilotKeys(data) {
		return pilotOptions{}, errPilotFileJSON
	}
	p := pilotOptions{enabled: true, relay: pilotPrivateTURN, scope: string(fields["scope"])}
	stringFields := [...]struct {
		key   string
		value *string
	}{
		{"admin_listen", &p.adminListen},
		{"signal_listen", &p.signalListen},
		{"viewer_origin", &p.viewerOrigin},
		{"employee_signal_listen", &p.employeeSignalListen},
		{"employee_origin", &p.employeeOrigin},
		{"host_signal_listen", &p.hostSignalListen},
		{"host_origin", &p.hostOrigin},
		{"secret_file", &p.secretFile},
		{"viewer_ip", &p.viewerIP},
		{"host_ip", &p.hostIP},
		{"relay_ip", &p.relayIP},
	}
	if len(fields) != len(stringFields)+1 || p.scope == "" {
		return pilotOptions{}, errPilotFileJSON
	}
	for _, field := range stringFields {
		if json.Unmarshal(fields[field.key], field.value) != nil || *field.value == "" {
			return pilotOptions{}, errPilotFileJSON
		}
	}
	// Keep validated endpoints literal. Go also parses brackets around IPv4 and DNS.
	for _, listen := range [...]string{p.adminListen, p.signalListen, p.employeeSignalListen, p.hostSignalListen} {
		if !strings.HasPrefix(listen, "127.0.0.1:") {
			return pilotOptions{}, errPilotFileJSON
		}
	}
	for _, origin := range [...]string{p.viewerOrigin, p.employeeOrigin, p.hostOrigin} {
		if strings.ContainsAny(origin, "[]") {
			return pilotOptions{}, errPilotFileJSON
		}
	}
	if !absolutePilotPath(p.secretFile) {
		return pilotOptions{}, errPilotFileJSON
	}
	return p, nil
}

func readPilotFile(path string) (pilotOptions, os.FileInfo, error) {
	// The profile uses the same Linux owner, regular-file, and no-follow checks as the secret.
	file, err := openPilotSecret(path)
	if err != nil {
		return pilotOptions{}, nil, errPilotFileRead
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !canonicalPilotPath(path) {
		return pilotOptions{}, nil, errPilotFileRead
	}
	data, err := io.ReadAll(io.LimitReader(file, pilotFileLimit+1))
	if err != nil {
		return pilotOptions{}, nil, errPilotFileRead
	}
	pilot, err := decodePilotFile(data)
	return pilot, info, err
}

type pilotFileResult struct {
	OK         bool   `json:"ok"`
	Activation string `json:"activation"`
	Error      string `json:"error,omitempty"`
}

func runPilotFile(args []string, output io.Writer, lookupRelayIP func(netip.Addr) error) int {
	report := func(activation, stage string) int {
		result := pilotFileResult{OK: stage == "", Activation: activation, Error: stage}
		if err := json.NewEncoder(output).Encode(result); err != nil || !result.OK {
			return 1
		}
		return 0
	}
	cmd, err := parsePilotFileArgs(args)
	if err != nil {
		return report("not-attempted", errPilotFileArgs.Error())
	}
	pilot, info, err := readPilotFile(cmd.path)
	if err != nil {
		return report("not-attempted", err.Error())
	}
	if pilot.secretFile == cmd.path || pilotPathWithin(cmd.path, cmd.web) || pilotPathWithin(pilot.secretFile, cmd.web) ||
		!canonicalPilotPath(pilot.secretFile) || !canonicalPilotPath(cmd.web) {
		return report("not-attempted", "paths")
	}
	setup, failure := prepareManagedPilot(options{pilot: pilot, web: cmd.web}, info)
	if failure != nil {
		return report("not-attempted", failure.stage)
	}
	if lookupRelayIP(setup.config.relayIP) != nil {
		return report("not-attempted", "relay-ip")
	}
	if !cmd.activate {
		return report("not-attempted", "")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := runManagedPilot(ctx, setup); err != nil {
		return report("failed", "startup")
	}
	return 0
}
