package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPilotSecretFilePermissionsAndFormat(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "private-token")
	for _, tc := range []struct {
		name, text string
		mode       os.FileMode
		allowed    bool
	}{
		{"read only", managedTestSecret, 0400, true},
		{"owner write and newline", managedTestSecret + "\n", 0600, true},
		{"group read", managedTestSecret, 0640, false},
		{"world read", managedTestSecret, 0604, false},
		{"owner cannot read", managedTestSecret, 0200, false},
		{"too short", managedTestSecret[1:], 0600, false},
		{"extra newline", managedTestSecret + "\n\n", 0600, false},
		{"uppercase", strings.ToUpper(managedTestSecret), 0600, false},
		{"all zero", strings.Repeat("0", pilotSecretLength), 0600, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(secretPath, []byte(tc.text), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(secretPath, tc.mode); err != nil {
				t.Fatal(err)
			}
			secret, err := readPilotSecret(secretPath)
			if (err == nil) != tc.allowed || (tc.allowed && (secret.value != managedTestSecret || secret.info == nil)) {
				t.Fatal("unexpected owner-only secret-file result")
			}
			if err := os.Chmod(secretPath, 0600); err != nil {
				t.Fatal(err)
			}
		})
	}
	if err := os.WriteFile(secretPath, []byte(managedTestSecret), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "alias")
	if err := os.Symlink(secretPath, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, link, filepath.Join(dir, "missing")} {
		if secret, err := readPilotSecret(path); err == nil || secret.value != "" {
			t.Fatal("pilot accepted a directory, symbolic link, or missing secret")
		}
	}
}
