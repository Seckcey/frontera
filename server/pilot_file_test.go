package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"
)

func pilotFileTestFields(secret string) map[string]any {
	return map[string]any{
		"admin_listen":           "127.0.0.1:10841",
		"signal_listen":          "127.0.0.1:10842",
		"viewer_origin":          "https://staff.portal.invalid:8443",
		"employee_signal_listen": "127.0.0.1:10843",
		"employee_origin":        "https://employee.portal.invalid",
		"host_signal_listen":     "127.0.0.1:10844",
		"host_origin":            "https://host.fixture-tailnet.ts.net",
		"secret_file":            secret,
		"scope":                  map[string]int{"tenant_id": 11, "client_id": 23, "agent_id": 31, "staff_user_id": 42},
		"viewer_ip":              "100.101.70.8",
		"host_ip":                "100.101.70.9",
		"relay_ip":               "100.101.70.10",
	}
}

func pilotFileTestData(t *testing.T, fields map[string]any) []byte {
	t.Helper()
	data, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestPilotFileArguments(t *testing.T) {
	path, web := filepath.Join(t.TempDir(), "profile.json"), filepath.Join(t.TempDir(), "web")
	tests := []struct {
		name     string
		args     []string
		fileMode bool
		valid    bool
		activate bool
	}{
		{"legacy flags", []string{"-pilot", "-pilot-admin-listen", "127.0.0.1:10841"}, false, false, false},
		{"one argument pair each", []string{"-pilot-file", path, "-web", web}, true, true, false},
		{"long and inline spelling", []string{"--web=" + web, "--pilot-file=" + path, "-pilot"}, true, true, true},
		{"no file", []string{"-web", web}, false, false, false},
		{"file without web", []string{"-pilot-file", path}, true, false, false},
		{"empty file", []string{"-pilot-file=", "-web", web}, true, false, false},
		{"missing file value", []string{"-web", web, "-pilot-file"}, true, false, false},
		{"file flag as web value", []string{"-web", "--pilot-file", path}, true, false, false},
		{"web flag as file value", []string{"--pilot-file", "-web", web}, true, false, false},
		{"pilot flag as file value", []string{"--pilot-file", "-pilot", "-web=" + web}, true, false, false},
		{"unsupported file spelling", []string{"---pilot-file=" + path, "-web", web}, true, false, false},
		{"duplicated file", []string{"-pilot-file", path, "--pilot-file=" + path, "-web", web}, true, false, false},
		{"duplicated web", []string{"-pilot-file=" + path, "-web", web, "--web=" + web}, true, false, false},
		{"duplicated pilot", []string{"-pilot-file", path, "--pilot", "-pilot", "-web", web}, true, false, false},
		{"ambiguous pilot value", []string{"-pilot-file=" + path, "-pilot=true", "-web", web}, true, false, false},
		{"explicit attended default", []string{"-pilot-file=" + path, "-listen=127.0.0.1:0", "-web", web}, true, false, false},
		{"explicit pilot default", []string{"-pilot-file=" + path, "-pilot-relay=", "-web", web}, true, false, false},
		{"explicit boolean default", []string{"-pilot-file=" + path, "-test-turn=true", "-web", web}, true, false, false},
		{"positional", []string{"-pilot-file=" + path, "-web", web, "unexpected"}, true, false, false},
		{"separator cannot hide flags", []string{"--", "-pilot-file=" + path, "-web", web}, true, false, false},
		{"relative web", []string{"-pilot-file=" + path, "-web", "web"}, true, false, false},
		{"unclean file", []string{"-pilot-file=" + path + string(filepath.Separator) + "..", "-web", web}, true, false, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if requestsPilotFile(test.args) != test.fileMode {
				t.Fatal("wrong dispatch between existing and file modes")
			}
			cmd, err := parsePilotFileArgs(test.args)
			if (err == nil) != test.valid {
				t.Fatal("wrong file argument acceptance")
			}
			if test.valid && (cmd.path != path || cmd.web != web || cmd.activate != test.activate) {
				t.Fatal("wrong interpretation of file arguments")
			}
		})
	}
}

func TestPilotFileStrictJSON(t *testing.T) {
	// Escapes may appear in string values, including Windows paths and this ampersand.
	secret := filepath.Join(t.TempDir(), "secret & copy")
	fields := pilotFileTestFields(secret)
	data := pilotFileTestData(t, fields)
	pilot, err := decodePilotFile(data)
	if err != nil || !pilot.enabled || pilot.relay != pilotPrivateTURN || pilot.secretFile != secret {
		t.Fatal("could not decode the full private profile")
	}
	config, err := validatePilot(options{pilot: pilot})
	if err != nil || config.employeeOrigin == nil || config.hostOrigin == nil || config.scope.StaffID != 42 {
		t.Fatal("full profile did not use the existing managed validation")
	}
	damaged := map[string][]byte{
		"empty":                  nil,
		"oversize":               append(bytes.Repeat([]byte(" "), pilotFileLimit), data...),
		"invalid UTF-8":          append([]byte{0xff}, data...),
		"trailing JSON":          append(append([]byte{}, data...), []byte(" {}")...),
		"duplicate member":       append([]byte(`{"admin_listen":"127.0.0.1:10841",`), data[1:]...),
		"duplicate escaped key":  append([]byte(`{"\u0061dmin_listen":"127.0.0.1:10841",`), data[1:]...),
		"escaped profile key":    bytes.Replace(data, []byte(`"admin_listen"`), []byte(`"\u0061dmin_listen"`), 1),
		"escaped scope key":      bytes.Replace(data, []byte(`"staff_user_id"`), []byte(`"staff_user_i\u0064"`), 1),
		"alternate profile name": bytes.Replace(data, []byte(`"admin_listen"`), []byte(`"adminListen"`), 1),
		"duplicate scope member": bytes.Replace(data, []byte(`"scope":{`), []byte(`"scope":{"agent_id":31,`), 1),
	}
	for name, invalid := range damaged {
		t.Run(name, func(t *testing.T) {
			pilot, err := decodePilotFile(invalid)
			if err == nil {
				_, err = validatePilot(options{pilot: pilot})
			}
			if err == nil {
				t.Fatal("accepted invalid profile JSON")
			}
		})
	}

	for _, test := range []struct {
		name, field string
		value       any
	}{
		{"missing employee signal", "employee_signal_listen", nil},
		{"direct override", "relay", pilotDirect},
		{"inline secret", "secret", "synthetic-secret"},
		{"relative secret file", "secret_file", "private-token"},
		{"empty host origin", "host_origin", ""},
		{"role with client origin", "host_origin", "https://host.portal.invalid"},
		{"duplicate viewer origin", "employee_origin", fields["viewer_origin"]},
		{"duplicate port", "host_signal_listen", fields["employee_signal_listen"]},
		{"bracketed duplicate port", "host_signal_listen", "[127.0.0.1]:10843"},
		{"bracketed unique port", "admin_listen", "[127.0.0.1]:10841"},
		{"nonloopback listener", "admin_listen", "0.0.0.0:10841"},
		{"noncanonical port", "signal_listen", "127.0.0.1:010842"},
		{"noncanonical origin", "viewer_origin", "https://staff.portal.invalid:443"},
		{"bracketed staff DNS", "viewer_origin", "https://[staff.portal.invalid]:8443"},
		{"bracketed employee IPv4", "employee_origin", "https://[100.101.70.11]"},
		{"bracketed host DNS", "host_origin", "https://[host.fixture-tailnet.ts.net]"},
		{"duplicate device IPv4", "host_ip", fields["viewer_ip"]},
		{"relay outside tailnet", "relay_ip", "127.0.0.1"},
		{"mixed-case scope role", "scope", map[string]int{"tenant_id": 11, "client_id": 23, "agent_id": 31, "Staff_User_ID": 42}},
		{"zero scope ID", "scope", map[string]int{"tenant_id": 0, "client_id": 23, "agent_id": 31, "staff_user_id": 42}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fields := pilotFileTestFields(secret)
			fields[test.field] = test.value
			pilot, err := decodePilotFile(pilotFileTestData(t, fields))
			if err == nil {
				_, err = validatePilot(options{pilot: pilot})
			}
			if err == nil {
				t.Fatal("accepted incomplete or mismatched private pilot")
			}
		})
	}
}
