package main

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type pilotFileTestFixture struct {
	dir, path, web, secret string
	fields                 map[string]any
}

func writePilotFileTestData(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func newPilotFileTestFixture(t *testing.T) pilotFileTestFixture {
	t.Helper()
	dir := t.TempDir()
	fixture := pilotFileTestFixture{
		dir: dir, path: filepath.Join(dir, "private-pilot.json"), web: filepath.Join(dir, "web"),
		secret: filepath.Join(dir, "bearer"),
	}
	fixture.fields = pilotFileTestFields(fixture.secret)
	if err := os.Mkdir(fixture.web, 0o700); err != nil {
		t.Fatal(err)
	}
	writePilotFileTestData(t, fixture.secret, []byte(managedTestSecret+"\n"))
	writePilotFileTestData(t, filepath.Join(fixture.web, "managed.css"), []byte("main { display: block; }\n"))
	writePilotFileTestData(t, filepath.Join(fixture.web, "managed-relay.js"), []byte("export const synthetic = true;\n"))
	fixture.writeProfile(t)
	return fixture
}

func (f pilotFileTestFixture) writeProfile(t *testing.T) {
	t.Helper()
	writePilotFileTestData(t, f.path, pilotFileTestData(t, f.fields))
}

func TestPilotFileDryCheckOnOccupiedPorts(t *testing.T) {
	fixture := newPilotFileTestFixture(t)
	for _, name := range []string{"admin_listen", "signal_listen", "employee_signal_listen", "host_signal_listen"} {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		fixture.fields[name] = listener.Addr().String()
	}
	fixture.writeProfile(t)
	if err := os.Chmod(fixture.path, 0o400); err != nil {
		t.Fatal(err)
	}
	lookups := 0
	var output bytes.Buffer
	code := runPilotFile([]string{"--pilot-file=" + fixture.path, "-web", fixture.web}, &output, func(ip netip.Addr) error {
		lookups++
		if ip.String() != fixture.fields["relay_ip"] {
			t.Fatal("checked the wrong local relay IP")
		}
		return nil
	})
	if code != 0 || lookups != 1 || output.String() != "{\"ok\":true,\"activation\":\"not-attempted\"}\n" {
		t.Fatal("dry check failed with occupied endpoints or gave an unexpected receipt")
	}
}

func TestPilotFilePreflightRefusals(t *testing.T) {
	for _, test := range []struct {
		name, stage string
		mutate      func(*testing.T, *pilotFileTestFixture)
	}{
		{"group-readable profile", "profile-file", func(t *testing.T, f *pilotFileTestFixture) {
			if err := os.Chmod(f.path, 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{"owner cannot read profile", "profile-file", func(t *testing.T, f *pilotFileTestFixture) {
			if err := os.Chmod(f.path, 0o200); err != nil {
				t.Fatal(err)
			}
		}},
		{"profile symbolic link", "profile-file", func(t *testing.T, f *pilotFileTestFixture) {
			alias := filepath.Join(f.dir, "profile-alias")
			if err := os.Symlink(f.path, alias); err != nil {
				t.Fatal(err)
			}
			f.path = alias
		}},
		{"malformed profile", "profile-json", func(t *testing.T, f *pilotFileTestFixture) {
			writePilotFileTestData(t, f.path, []byte("{\""+managedTestSecret+"\":"))
		}},
		{"oversize profile", "profile-json", func(t *testing.T, f *pilotFileTestFixture) {
			writePilotFileTestData(t, f.path, bytes.Repeat([]byte(" "), pilotFileLimit+1))
		}},
		{"nonprivate host", "configuration", func(t *testing.T, f *pilotFileTestFixture) {
			f.fields["host_origin"] = "https://host.invalid"
			f.writeProfile(t)
		}},
		{"profile under the web directory", "paths", func(t *testing.T, f *pilotFileTestFixture) {
			f.path = filepath.Join(f.web, "private-profile.json")
			f.writeProfile(t)
		}},
		{"secret under the web directory", "paths", func(t *testing.T, f *pilotFileTestFixture) {
			f.secret = filepath.Join(f.web, "private-token")
			writePilotFileTestData(t, f.secret, []byte(managedTestSecret))
			f.fields["secret_file"] = f.secret
			f.writeProfile(t)
		}},
		{"same path for profile and secret", "paths", func(t *testing.T, f *pilotFileTestFixture) {
			f.fields["secret_file"] = f.path
			f.writeProfile(t)
		}},
		{"web directory symbolic link", "paths", func(t *testing.T, f *pilotFileTestFixture) {
			alias := filepath.Join(f.dir, "web-alias")
			if err := os.Symlink(f.web, alias); err != nil {
				t.Fatal(err)
			}
			f.web = alias
		}},
		{"group-readable secret", "secret", func(t *testing.T, f *pilotFileTestFixture) {
			if err := os.Chmod(f.secret, 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{"profile hard link at an asset", "assets", func(t *testing.T, f *pilotFileTestFixture) {
			asset := filepath.Join(f.web, "managed.css")
			if err := os.Remove(asset); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(f.path, asset); err != nil {
				t.Fatal(err)
			}
		}},
		{"secret bytes in an asset", "assets", func(t *testing.T, f *pilotFileTestFixture) {
			writePilotFileTestData(t, filepath.Join(f.web, "managed-relay.js"), []byte(managedTestSecret))
		}},
		{"relay not assigned", "relay-ip", func(*testing.T, *pilotFileTestFixture) {}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newPilotFileTestFixture(t)
			test.mutate(t, &fixture)
			var output bytes.Buffer
			lookups := 0
			code := runPilotFile([]string{"-pilot", "-pilot-file", fixture.path, "-web", fixture.web}, &output, func(ip netip.Addr) error {
				lookups++
				return errors.New(managedTestSecret + " " + ip.String() + " " + fixture.path)
			})
			want := "{\"ok\":false,\"activation\":\"not-attempted\",\"error\":\"" + test.stage + "\"}\n"
			if code != 1 || output.String() != want || (lookups == 1) != (test.stage == "relay-ip") {
				t.Fatal("startup was not quietly refused at the expected stage")
			}
		})
	}
}

func TestPilotFileMixedArgumentsAreNotEchoed(t *testing.T) {
	fixture := newPilotFileTestFixture(t)
	var output bytes.Buffer
	code := runPilotFile([]string{"-pilot-file", fixture.path, "-web", fixture.web, "-pilot-scope", managedTestSecret},
		&output, func(netip.Addr) error {
			t.Fatal("mixed command inspected relay")
			return nil
		})
	if code != 1 || strings.Contains(output.String(), fixture.path) || strings.Contains(output.String(), managedTestSecret) ||
		output.String() != "{\"ok\":false,\"activation\":\"not-attempted\",\"error\":\"arguments\"}\n" {
		t.Fatal("file mode exposed command arguments or started on mixed flags")
	}
}
