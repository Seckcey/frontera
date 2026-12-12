package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var gatewayRoles = []role{
	{"admin-server", "admin.frontera.internal"},
	{"staff-server", "staff.frontera.internal"},
	{"employee-server", "employee.frontera.internal"},
}
var milepostRoles = []role{{stem: "admin-client"}, {stem: "staff-client"}}

func testKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal("could not generate a synthetic key")
	}
	return key
}

func marshalTest(t *testing.T, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal("could not encode a synthetic request field")
	}
	return der
}

// Build fixture requests with Go's independent CSR encoder and the public
// prepare_identity.py fields, including its UTF-8 common name.
func testCSR(t *testing.T, r role, key *ecdsa.PrivateKey, change func(*x509.CertificateRequest)) []byte {
	t.Helper()
	commonName, err := asn1.MarshalWithParams(r.stem, "utf8")
	if err != nil {
		t.Fatal("could not encode the synthetic subject")
	}
	subject := pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: asn1.RawValue{FullBytes: commonName}}}}
	eku := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
	if r.dns != "" {
		eku[8] = 1
	}
	csr := &x509.CertificateRequest{
		RawSubject: marshalTest(t, subject),
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: marshalTest(t, struct{}{})},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true,
				Value: marshalTest(t, asn1.BitString{Bytes: []byte{0x80}, BitLength: 1})},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: marshalTest(t, []asn1.ObjectIdentifier{eku})},
		},
	}
	if r.dns != "" {
		csr.ExtraExtensions = append(csr.ExtraExtensions, pkix.Extension{
			Id:    asn1.ObjectIdentifier{2, 5, 29, 17},
			Value: marshalTest(t, []asn1.RawValue{{Class: 2, Tag: 2, Bytes: []byte(r.dns)}}),
		})
	}
	if change != nil {
		change(csr)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, csr, key)
	if err != nil {
		t.Fatal("could not create a signed synthetic request")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func requestBatch(t *testing.T, mode string, roles []role) ([]string, []*ecdsa.PrivateKey) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal("could not resolve the fixture directory")
	}
	args := []string{mode, dir}
	var keys []*ecdsa.PrivateKey
	for _, r := range roles {
		key := testKey(t, elliptic.P256())
		data := testCSR(t, r, key, nil)
		if err := os.WriteFile(filepath.Join(dir, r.stem+".csr"), data, 0o600); err != nil {
			t.Fatal("could not write a synthetic public request")
		}
		args = append(args, fmt.Sprintf("%x", sha256.Sum256(data)))
		keys = append(keys, key)
	}
	return args, keys
}

func parseReceipt(t *testing.T, receipt certReceipt) *x509.Certificate {
	t.Helper()
	block, rest := pem.Decode([]byte(receipt.PEM))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 ||
		receipt.DERSHA256 != fmt.Sprintf("%x", sha256.Sum256(block.Bytes)) {
		t.Fatal("expected one public certificate with the correct DER pin")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal("could not parse the issued public certificate")
	}
	return cert
}

func issueTestBatch(t *testing.T, args []string) batchReceipt {
	t.Helper()
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		t.Fatal(err)
	}
	if out.Len() > 4096 || bytes.Count(out.Bytes(), []byte{'\n'}) != 1 ||
		bytes.Contains(out.Bytes(), []byte("PRIVATE KEY")) {
		t.Fatal("expected one bounded, public-only JSON receipt")
	}
	dec := json.NewDecoder(&out)
	dec.DisallowUnknownFields()
	var batch batchReceipt
	if err := dec.Decode(&batch); err != nil {
		t.Fatal("invalid public receipt shape")
	}
	return batch
}

func TestIssueBoundShortLivedBatches(t *testing.T) {
	for _, tc := range []struct {
		mode  string
		roles []role
		eku   x509.ExtKeyUsage
		wrong x509.ExtKeyUsage
	}{
		{"gateway", gatewayRoles, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		{"milepost", milepostRoles, x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			args, keys := requestBatch(t, tc.mode, tc.roles)
			batch := issueTestBatch(t, args)
			if batch.Mode != tc.mode || len(batch.Leaves) != len(tc.roles) {
				t.Fatal("wrong batch or role count")
			}
			root := parseReceipt(t, batch.Root)
			freshRoot := parseReceipt(t, issueTestBatch(t, args).Root)
			if bytes.Equal(root.RawSubjectPublicKeyInfo, freshRoot.RawSubjectPublicKeyInfo) ||
				!root.IsCA || !root.BasicConstraintsValid || root.MaxPathLen != 0 || !root.MaxPathLenZero ||
				!bytes.Equal(root.RawIssuer, root.RawSubject) || len(root.SubjectKeyId) == 0 ||
				!bytes.Equal(root.AuthorityKeyId, root.SubjectKeyId) ||
				root.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign ||
				!slices.Equal(root.ExtKeyUsage, []x509.ExtKeyUsage{tc.eku}) ||
				root.NotAfter.Sub(root.NotBefore) > 72*time.Hour || root.CheckSignatureFrom(root) != nil {
				t.Fatal("invalid fresh issuing root")
			}
			pool := x509.NewCertPool()
			pool.AddCert(root)
			for i, entry := range batch.Leaves {
				role := tc.roles[i]
				cert := parseReceipt(t, entry.certReceipt)
				key, ok := cert.PublicKey.(*ecdsa.PublicKey)
				var dns []string
				if role.dns != "" {
					dns = []string{role.dns}
				}
				if !ok || !key.Equal(&keys[i].PublicKey) || entry.Stem != role.stem || cert.Subject.CommonName != role.stem ||
					len(cert.Subject.Names) != 1 || cert.SignatureAlgorithm != x509.ECDSAWithSHA256 ||
					cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage != x509.KeyUsageDigitalSignature ||
					!slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{tc.eku}) || !slices.Equal(cert.DNSNames, dns) ||
					len(cert.EmailAddresses)+len(cert.URIs)+len(cert.IPAddresses) != 0 ||
					len(cert.SubjectKeyId) == 0 || !bytes.Equal(cert.AuthorityKeyId, root.SubjectKeyId) ||
					!cert.NotBefore.Equal(root.NotBefore) || !cert.NotAfter.Equal(root.NotAfter) ||
					cert.NotAfter.Sub(cert.NotBefore) <= 0 {
					t.Fatal("invalid role-specific leaf")
				}
				options := x509.VerifyOptions{Roots: pool, DNSName: role.dns, KeyUsages: []x509.ExtKeyUsage{tc.eku}}
				if chain, err := cert.Verify(options); err != nil || len(chain) != 1 || len(chain[0]) != 2 {
					t.Fatal("expected a valid direct chain")
				}
				options.KeyUsages = []x509.ExtKeyUsage{tc.wrong}
				if _, err := cert.Verify(options); err == nil {
					t.Fatal("the chain accepted the other TLS purpose")
				}
				if err := cert.VerifyHostname("wrong.frontera.internal"); err == nil {
					t.Fatal("the leaf accepted another DNS identity")
				}
			}
			entries, err := os.ReadDir(args[1])
			if err != nil || len(entries) != len(tc.roles) {
				t.Fatal("issuance left additional files")
			}
			for i, r := range tc.roles {
				source, err := os.ReadFile(filepath.Join(args[1], r.stem+".csr"))
				if err != nil || fmt.Sprintf("%x", sha256.Sum256(source)) != args[i+2] {
					t.Fatal("issuance modified an input request")
				}
			}
		})
	}
}

func TestRejectsUndeclaredRequestFields(t *testing.T) {
	server := gatewayRoles[0]
	key := testKey(t, elliptic.P256())
	replaceSAN := func(csr *x509.CertificateRequest, kind int, value []byte) {
		csr.ExtraExtensions[3].Value = marshalTest(t, []asn1.RawValue{
			{Class: 2, Tag: 2, Bytes: []byte(server.dns)}, {Class: 2, Tag: kind, Bytes: value},
		})
	}
	for name, change := range map[string]func(*x509.CertificateRequest){
		"extra-subject": func(csr *x509.CertificateRequest) {
			csr.RawSubject = nil
			csr.Subject = pkix.Name{CommonName: server.stem, Organization: []string{"synthetic-extra"}}
		},
		"wrong-signature": func(csr *x509.CertificateRequest) { csr.SignatureAlgorithm = x509.ECDSAWithSHA384 },
		"ca": func(csr *x509.CertificateRequest) {
			csr.ExtraExtensions[0].Value = marshalTest(t, struct{ IsCA bool }{true})
		},
		"extra-key-usage": func(csr *x509.CertificateRequest) {
			csr.ExtraExtensions[1].Value = marshalTest(t, asn1.BitString{Bytes: []byte{0x84}, BitLength: 6})
		},
		"missing-eku": func(csr *x509.CertificateRequest) {
			csr.ExtraExtensions = slices.Delete(csr.ExtraExtensions, 2, 3)
		},
		"wrong-eku": func(csr *x509.CertificateRequest) {
			csr.ExtraExtensions[2].Value = marshalTest(t, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 2}})
		},
		"extra-dns": func(csr *x509.CertificateRequest) {
			replaceSAN(csr, 2, []byte("other.frontera.internal"))
		},
		"hidden-general-name": func(csr *x509.CertificateRequest) {
			replaceSAN(csr, 8, []byte{42, 3, 4}) // registeredID
		},
		"extra-extension": func(csr *x509.CertificateRequest) {
			csr.ExtraExtensions = append(csr.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{5, 0}})
		},
		"extra-hidden-attribute": func(csr *x509.CertificateRequest) {
			csr.Attributes = []pkix.AttributeTypeAndValueSET{{
				Type:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7},
				Value: [][]pkix.AttributeTypeAndValue{{{Type: asn1.ObjectIdentifier{1, 2, 3}, Value: "synthetic"}}},
			}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			data := testCSR(t, server, key, change)
			if _, _, err := checkRequest(data, server); err == nil {
				t.Fatal("accepted an undeclared CSR field")
			}
		})
	}

	client := milepostRoles[0]
	wrongRole := gatewayRoles[1]
	wrongDNS := role{server.stem, "another.frontera.internal"}
	signed := testCSR(t, server, key, nil)
	block, _ := pem.Decode(signed)
	withTrailingDER := &pem.Block{Type: block.Type, Bytes: append(bytes.Clone(block.Bytes), 5, 0)}
	block.Bytes[len(block.Bytes)-1] ^= 1
	tampered := pem.EncodeToMemory(block)
	for name, data := range map[string][]byte{
		"role":           testCSR(t, wrongRole, key, nil),
		"dns":            testCSR(t, wrongDNS, key, nil),
		"curve":          testCSR(t, server, testKey(t, elliptic.P384()), nil),
		"signature":      tampered,
		"trailing-data":  append(bytes.Clone(signed), []byte("synthetic-trailing")...),
		"trailing-der":   pem.EncodeToMemory(withTrailingDER),
		"two-pem-blocks": append(bytes.Clone(signed), signed...),
		"crlf":           bytes.ReplaceAll(signed, []byte{'\n'}, []byte{'\r', '\n'}),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := checkRequest(data, server); err == nil {
				t.Fatal("accepted an altered certificate request")
			}
		})
	}
	clientWithSAN := testCSR(t, client, key, func(csr *x509.CertificateRequest) { csr.DNSNames = []string{server.dns} })
	if _, _, err := checkRequest(clientWithSAN, client); err == nil {
		t.Fatal("accepted a client SAN")
	}
}

func TestRejectsUnapprovedOrMixedBatch(t *testing.T) {
	assertRefused := func(t *testing.T, args []string) {
		t.Helper()
		var out bytes.Buffer
		err := run(args, &out)
		if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "synthetic-canary") {
			t.Fatal("expected a sanitized refusal with no public or private material")
		}
	}
	args, keys := requestBatch(t, "gateway", gatewayRoles)
	for name, change := range map[string]func([]string) []string{
		"mode":         func(args []string) []string { args[0] = "synthetic-canary"; return args },
		"relative-dir": func(args []string) []string { args[1] = "synthetic-canary"; return args },
		"missing-pin":  func(args []string) []string { return args[:len(args)-1] },
		"extra-pin":    func(args []string) []string { return append(args, "synthetic-canary") },
		"malformed":    func(args []string) []string { args[4] = "synthetic-canary"; return args },
		"uppercase":    func(args []string) []string { args[4] = strings.ToUpper(args[4]); return args },
		"out-of-order": func(args []string) []string { args[2], args[3] = args[3], args[2]; return args },
		"unapproved":   func(args []string) []string { args[4] = strings.Repeat("a", 64); return args },
	} {
		t.Run(name, func(t *testing.T) { assertRefused(t, change(slices.Clone(args))) })
	}
	extra := filepath.Join(args[1], "synthetic-canary.key")
	if err := os.WriteFile(extra, []byte("synthetic-canary"), 0o600); err != nil {
		t.Fatal("could not create the non-CSR sentinel")
	}
	assertRefused(t, args)
	if err := os.Remove(extra); err != nil {
		t.Fatal("could not remove the fixture sentinel")
	}
	last := filepath.Join(args[1], "employee-server.csr")
	for _, rejected := range [][]byte{
		testCSR(t, milepostRoles[0], testKey(t, elliptic.P256()), nil), // Mixed audiences.
		testCSR(t, gatewayRoles[2], keys[0], nil),                      // Same key as the first role.
		[]byte(strings.Repeat("x", (16<<10)+1)),                        // Exceeds the public file bound.
	} {
		if err := os.WriteFile(last, rejected, 0o600); err != nil {
			t.Fatal("could not set the final public fixture request")
		}
		args[4] = fmt.Sprintf("%x", sha256.Sum256(rejected))
		assertRefused(t, args)
	}
	if err := os.Remove(last); err != nil {
		t.Fatal("could not remove the synthetic CSR")
	}
	assertRefused(t, args)
	if err := os.Mkdir(last, 0o700); err != nil {
		t.Fatal("could not create a nonregular fixture entry")
	}
	assertRefused(t, args)
}
