package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var gatewayStaffRoles = []role{
	{"admin-server", "admin.frontera.internal"},
	{"staff-server", "staff.frontera.internal"},
}

func TestIssueServiceBatches(t *testing.T) {
	fixedNow := time.Date(2026, time.December, 14, 8, 13, 58, 987654321, time.FixedZone("UTC-8", -28800))
	wantFixedStart := fixedNow.UTC().Truncate(time.Second)

	for _, tc := range []struct {
		mode  string
		roles []role
		ttl   time.Duration
		eku   x509.ExtKeyUsage
		wrong x509.ExtKeyUsage
	}{
		{"gateway-staff", gatewayStaffRoles, 90 * 24 * time.Hour, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		{"milepost-staff", milepostRoles, 90 * 24 * time.Hour, x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		{"gateway", gatewayRoles, 72 * time.Hour, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		{"milepost", milepostRoles, 72 * time.Hour, x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			args, keys := requestBatch(t, tc.mode, tc.roles)
			before := time.Now().UTC().Truncate(time.Second)
			batch := issueTestBatch(t, args)
			after := time.Now().UTC().Truncate(time.Second)

			if batch.Mode != tc.mode || len(batch.Leaves) != len(tc.roles) {
				t.Fatalf("unexpected mode %q or leaf count %d", batch.Mode, len(batch.Leaves))
			}

			root := parseReceipt(t, batch.Root)
			freshRoot := parseReceipt(t, issueTestBatch(t, args).Root)
			if bytes.Equal(root.RawSubjectPublicKeyInfo, freshRoot.RawSubjectPublicKeyInfo) ||
				!root.IsCA || !root.BasicConstraintsValid || root.MaxPathLen != 0 || !root.MaxPathLenZero ||
				!bytes.Equal(root.RawIssuer, root.RawSubject) || len(root.SubjectKeyId) == 0 ||
				!bytes.Equal(root.AuthorityKeyId, root.SubjectKeyId) ||
				root.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign ||
				!slices.Equal(root.ExtKeyUsage, []x509.ExtKeyUsage{tc.eku}) ||
				root.NotBefore.Before(before) || root.NotBefore.After(after) ||
				root.NotAfter.Sub(root.NotBefore) != tc.ttl || root.CheckSignatureFrom(root) != nil {
				t.Fatal("invalid issuing root certificate")
			}

			pool := x509.NewCertPool()
			pool.AddCert(root)
			otherPool := x509.NewCertPool()
			otherPool.AddCert(freshRoot)

			pubKeys := make([]*ecdsa.PublicKey, len(keys))
			for i, entry := range batch.Leaves {
				r := tc.roles[i]
				pubKeys[i] = &keys[i].PublicKey
				if strings.HasSuffix(tc.mode, "-staff") && strings.HasPrefix(entry.Stem, "employee-") {
					t.Fatal("unexpected employee role in service batch")
				}
				cert := parseReceipt(t, entry.certReceipt)
				key, ok := cert.PublicKey.(*ecdsa.PublicKey)
				var wantDNS []string
				if r.dns != "" {
					wantDNS = []string{r.dns}
				}
				if !ok || !key.Equal(pubKeys[i]) || entry.Stem != r.stem || cert.Subject.CommonName != r.stem ||
					len(cert.Subject.Names) != 1 || cert.SignatureAlgorithm != x509.ECDSAWithSHA256 ||
					cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage != x509.KeyUsageDigitalSignature ||
					!slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{tc.eku}) ||
					!slices.Equal(cert.DNSNames, wantDNS) ||
					len(cert.EmailAddresses)+len(cert.URIs)+len(cert.IPAddresses) != 0 ||
					len(cert.SubjectKeyId) == 0 || !bytes.Equal(cert.AuthorityKeyId, root.SubjectKeyId) ||
					!bytes.Equal(cert.RawIssuer, root.RawSubject) ||
					!cert.NotBefore.Equal(root.NotBefore) || !cert.NotAfter.Equal(root.NotAfter) ||
					cert.NotAfter.Sub(cert.NotBefore) != tc.ttl ||
					cert.CheckSignatureFrom(root) != nil || cert.CheckSignatureFrom(freshRoot) == nil {
					t.Fatalf("invalid leaf certificate for role %s", r.stem)
				}

				validAt := root.NotBefore.Add(tc.ttl / 2)
				opts := x509.VerifyOptions{
					Roots:       pool,
					DNSName:     r.dns,
					CurrentTime: validAt,
					KeyUsages:   []x509.ExtKeyUsage{tc.eku},
				}
				if chains, err := cert.Verify(opts); err != nil || len(chains) != 1 || len(chains[0]) != 2 {
					t.Fatalf("expected valid direct chain for %s: %v", r.stem, err)
				}
				for _, expiredAt := range []time.Time{
					root.NotBefore.Add(-time.Second),
					root.NotAfter.Add(time.Second),
				} {
					opts.CurrentTime = expiredAt
					if _, err := cert.Verify(opts); err == nil {
						t.Fatalf("leaf verified outside validity window at %v", expiredAt)
					}
				}
				opts.CurrentTime = validAt
				opts.KeyUsages = []x509.ExtKeyUsage{tc.wrong}
				if _, err := cert.Verify(opts); err == nil {
					t.Fatal("leaf verified for wrong EKU")
				}
				opts.KeyUsages = []x509.ExtKeyUsage{tc.eku}
				opts.Roots = otherPool
				if _, err := cert.Verify(opts); err == nil {
					t.Fatal("leaf verified against unrelated CA")
				}
				if r.dns != "" {
					otherRoleDNS := tc.roles[(i+1)%len(tc.roles)].dns
					if cert.VerifyHostname(r.dns) != nil || cert.VerifyHostname(otherRoleDNS) == nil {
						t.Fatal("server SAN verification failed")
					}
				} else if cert.VerifyHostname("admin.frontera.internal") == nil {
					t.Fatal("client certificate matched a server DNS name")
				}
			}

			fixedBatch, err := issue(tc.mode, tc.roles, pubKeys, fixedNow)
			if err != nil {
				t.Fatalf("direct issue failed: %v", err)
			}
			fixedRoot := parseReceipt(t, fixedBatch.Root)
			wantFixedEnd := wantFixedStart.Add(tc.ttl)
			if !fixedRoot.NotBefore.Equal(wantFixedStart) || !fixedRoot.NotAfter.Equal(wantFixedEnd) {
				t.Fatal("root validity window does not match exact start and duration")
			}
			for _, entry := range fixedBatch.Leaves {
				fixedLeaf := parseReceipt(t, entry.certReceipt)
				if !fixedLeaf.NotBefore.Equal(wantFixedStart) || !fixedLeaf.NotAfter.Equal(wantFixedEnd) {
					t.Fatal("leaf validity window does not match exact start and duration")
				}
			}

			entries, err := os.ReadDir(args[1])
			if err != nil || len(entries) != len(tc.roles) {
				t.Fatal("issuance persisted extra files")
			}
			for i, r := range tc.roles {
				source, err := os.ReadFile(filepath.Join(args[1], r.stem+".csr"))
				if err != nil || digest(source) != args[i+2] {
					t.Fatal("issuance altered input CSR")
				}
			}
		})
	}
}

func TestRejectsInvalidServiceRequests(t *testing.T) {
	writeCSR := func(t *testing.T, path string, data []byte) string {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("could not write synthetic CSR: %v", err)
		}
		return digest(data)
	}

	for _, mode := range []struct {
		name      string
		roles     []role
		otherRole role
		wrongEKU  asn1.ObjectIdentifier
	}{
		{"gateway-staff", gatewayStaffRoles, milepostRoles[1], asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}},
		{"milepost-staff", milepostRoles, gatewayStaffRoles[1], asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				wantErr error
				mutate  func(t *testing.T, args []string, keys []*ecdsa.PrivateKey) []string
			}{
				{
					name: "missing-pin",
					mutate: func(_ *testing.T, args []string, _ []*ecdsa.PrivateKey) []string {
						return args[:3]
					},
				},
				{
					name: "extra-employee-pin",
					mutate: func(t *testing.T, args []string, _ []*ecdsa.PrivateKey) []string {
						emp := testCSR(t, gatewayRoles[2], testKey(t, elliptic.P256()), nil)
						return append(args, digest(emp))
					},
				},
				{
					name: "extra-employee-csr-and-pin",
					mutate: func(t *testing.T, args []string, _ []*ecdsa.PrivateKey) []string {
						emp := testCSR(t, gatewayRoles[2], testKey(t, elliptic.P256()), nil)
						pin := writeCSR(t, filepath.Join(args[1], "employee-server.csr"), emp)
						return append(args, pin)
					},
				},
				{
					name: "extra-duration-arg",
					mutate: func(_ *testing.T, args []string, _ []*ecdsa.PrivateKey) []string {
						return append(args, "2160h")
					},
				},
				{
					name:    "extra-employee-csr-file",
					wantErr: errDirectory,
					mutate: func(t *testing.T, args []string, _ []*ecdsa.PrivateKey) []string {
						emp := testCSR(t, gatewayRoles[2], testKey(t, elliptic.P256()), nil)
						writeCSR(t, filepath.Join(args[1], "employee-server.csr"), emp)
						return args
					},
				},
				{
					name:    "extra-employee-client-csr-file",
					wantErr: errDirectory,
					mutate: func(t *testing.T, args []string, _ []*ecdsa.PrivateKey) []string {
						emp := testCSR(t, role{stem: "employee-client"}, testKey(t, elliptic.P256()), nil)
						writeCSR(t, filepath.Join(args[1], "employee-client.csr"), emp)
						return args
					},
				},
				{
					name:    "employee-file-replacing-staff",
					wantErr: errDirectory,
					mutate: func(t *testing.T, args []string, _ []*ecdsa.PrivateKey) []string {
						if err := os.Remove(filepath.Join(args[1], mode.roles[1].stem+".csr")); err != nil {
							t.Fatalf("could not remove staff CSR: %v", err)
						}
						emp := testCSR(t, gatewayRoles[2], testKey(t, elliptic.P256()), nil)
						args[3] = writeCSR(t, filepath.Join(args[1], "employee-server.csr"), emp)
						return args
					},
				},
				{
					name:    "employee-subject-in-staff-csr",
					wantErr: errRequest,
					mutate: func(t *testing.T, args []string, _ []*ecdsa.PrivateKey) []string {
						emp := testCSR(t, gatewayRoles[2], testKey(t, elliptic.P256()), nil)
						args[3] = writeCSR(t, filepath.Join(args[1], mode.roles[1].stem+".csr"), emp)
						return args
					},
				},
				{
					name:    "swapped-pin-order",
					wantErr: errRequest,
					mutate: func(_ *testing.T, args []string, _ []*ecdsa.PrivateKey) []string {
						args[2], args[3] = args[3], args[2]
						return args
					},
				},
				{
					name:    "swapped-role-csrs-with-matching-pins",
					wantErr: errRequest,
					mutate: func(t *testing.T, args []string, keys []*ecdsa.PrivateKey) []string {
						adminAsStaff := testCSR(t, mode.roles[1], keys[0], nil)
						staffAsAdmin := testCSR(t, mode.roles[0], keys[1], nil)
						args[2] = writeCSR(t, filepath.Join(args[1], mode.roles[0].stem+".csr"), adminAsStaff)
						args[3] = writeCSR(t, filepath.Join(args[1], mode.roles[1].stem+".csr"), staffAsAdmin)
						return args
					},
				},
				{
					name:    "cross-mode-role-mismatch",
					wantErr: errRequest,
					mutate: func(t *testing.T, args []string, _ []*ecdsa.PrivateKey) []string {
						wrong := testCSR(t, mode.otherRole, testKey(t, elliptic.P256()), nil)
						args[3] = writeCSR(t, filepath.Join(args[1], mode.roles[1].stem+".csr"), wrong)
						return args
					},
				},
				{
					name:    "wrong-eku-in-csr",
					wantErr: errRequest,
					mutate: func(t *testing.T, args []string, keys []*ecdsa.PrivateKey) []string {
						wrong := testCSR(t, mode.roles[1], keys[1], func(csr *x509.CertificateRequest) {
							csr.ExtraExtensions[2].Value = marshalTest(t, []asn1.ObjectIdentifier{mode.wrongEKU})
						})
						args[3] = writeCSR(t, filepath.Join(args[1], mode.roles[1].stem+".csr"), wrong)
						return args
					},
				},
				{
					name:    "wrong-san-in-csr",
					wantErr: errRequest,
					mutate: func(t *testing.T, args []string, keys []*ecdsa.PrivateKey) []string {
						var wrong []byte
						if mode.roles[1].dns != "" {
							wrong = testCSR(t, role{mode.roles[1].stem, "wrong.frontera.internal"}, keys[1], nil)
						} else {
							wrong = testCSR(t, mode.roles[1], keys[1], func(csr *x509.CertificateRequest) {
								csr.DNSNames = []string{"staff.frontera.internal"}
							})
						}
						args[3] = writeCSR(t, filepath.Join(args[1], mode.roles[1].stem+".csr"), wrong)
						return args
					},
				},
				{
					name:    "duplicate-public-key",
					wantErr: errRequest,
					mutate: func(t *testing.T, args []string, keys []*ecdsa.PrivateKey) []string {
						dup := testCSR(t, mode.roles[1], keys[0], nil)
						args[3] = writeCSR(t, filepath.Join(args[1], mode.roles[1].stem+".csr"), dup)
						return args
					},
				},
				{
					name:    "malformed-pin",
					wantErr: errPins,
					mutate: func(_ *testing.T, args []string, _ []*ecdsa.PrivateKey) []string {
						args[3] = "synthetic-canary"
						return args
					},
				},
				{
					name:    "uppercase-pin",
					wantErr: errPins,
					mutate: func(_ *testing.T, args []string, _ []*ecdsa.PrivateKey) []string {
						args[3] = strings.ToUpper(args[3])
						return args
					},
				},
				{
					name:    "zero-pin",
					wantErr: errPins,
					mutate: func(_ *testing.T, args []string, _ []*ecdsa.PrivateKey) []string {
						args[3] = strings.Repeat("0", 64)
						return args
					},
				},
				{
					name:    "unapproved-pin",
					wantErr: errRequest,
					mutate: func(_ *testing.T, args []string, _ []*ecdsa.PrivateKey) []string {
						pin := strings.Repeat("a", 64)
						if args[3] == pin {
							pin = strings.Repeat("b", 64)
						}
						args[3] = pin
						return args
					},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					args, keys := requestBatch(t, mode.name, mode.roles)
					mutated := tc.mutate(t, slices.Clone(args), keys)
					var out bytes.Buffer
					err := run(mutated, &out)
					if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "synthetic-canary") {
						t.Fatalf("expected sanitized refusal, got err=%v out=%q", err, out.String())
					}
					if tc.wantErr != nil {
						if !errors.Is(err, tc.wantErr) {
							t.Fatalf("expected error %v, got %v", tc.wantErr, err)
						}
					} else if err.Error() != usage || !strings.Contains(usage, "gateway-staff") || !strings.Contains(usage, "milepost-staff") {
						t.Fatalf("expected updated usage error, got %v", err)
					}
				})
			}
		})
	}

	k0 := &testKey(t, elliptic.P256()).PublicKey
	k1 := &testKey(t, elliptic.P256()).PublicKey
	k2 := &testKey(t, elliptic.P256()).PublicKey
	for name, call := range map[string]func() error{
		"unknown-mode": func() error {
			_, err := issue("unknown-staff", gatewayStaffRoles, []*ecdsa.PublicKey{k0, k1}, time.Now())
			return err
		},
		"extra-employee-role-in-service-issue": func() error {
			_, err := issue("gateway-staff", gatewayRoles, []*ecdsa.PublicKey{k0, k1, k2}, time.Now())
			return err
		},
		"swapped-roles-in-service-issue": func() error {
			_, err := issue("milepost-staff", []role{milepostRoles[1], milepostRoles[0]}, []*ecdsa.PublicKey{k0, k1}, time.Now())
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := call(); !errors.Is(err, errIssue) {
				t.Fatalf("expected errIssue, got %v", err)
			}
		})
	}
}
