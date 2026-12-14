package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const usage = "usage: frontera-issuer gateway <absolute-request-dir> <admin-server-PEM-sha256> <staff-server-PEM-sha256> <employee-server-PEM-sha256>\n" +
	"       frontera-issuer milepost <absolute-request-dir> <admin-client-PEM-sha256> <staff-client-PEM-sha256>\n" +
	"       frontera-issuer gateway-staff <absolute-request-dir> <admin-server-PEM-sha256> <staff-server-PEM-sha256>\n" +
	"       frontera-issuer milepost-staff <absolute-request-dir> <admin-client-PEM-sha256> <staff-client-PEM-sha256>"

const maxCSRBytes = 16 << 10
const lifetime = 72 * time.Hour
const serviceLifetime = 90 * 24 * time.Hour

var (
	errDirectory = errors.New("expected a dedicated local directory with exactly the required public CSR files")
	errPins      = errors.New("expected the approved lowercase CSR PEM SHA-256 pins in role order")
	errRequest   = errors.New("public CSR does not match its pin or required profile")
	errIssue     = errors.New("could not issue the pilot certificates")
	errOutput    = errors.New("could not write the public certificate batch")
)

type role struct {
	stem string
	dns  string
}

type certReceipt struct {
	PEM       string `json:"pem"`
	DERSHA256 string `json:"der_sha256"`
}

type leafReceipt struct {
	Stem string `json:"stem"`
	certReceipt
}

type batchReceipt struct {
	Mode   string        `json:"mode"`
	Root   certReceipt   `json:"root"`
	Leaves []leafReceipt `json:"leaves"`
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func loadRequests(dir string, roles []role, pins []string) ([]*ecdsa.PublicKey, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || filepath.Dir(dir) == dir ||
		strings.HasPrefix(filepath.ToSlash(dir), "//") {
		return nil, errDirectory
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil || resolved != dir {
		return nil, errDirectory
	}
	original, err := os.Lstat(dir)
	if err != nil || !original.IsDir() {
		return nil, errDirectory
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errDirectory
	}
	defer root.Close()
	folder, err := root.Open(".")
	if err != nil {
		return nil, errDirectory
	}
	defer folder.Close()
	opened, err := folder.Stat()
	if err != nil || !os.SameFile(original, opened) {
		return nil, errDirectory
	}
	entries, err := folder.ReadDir(len(roles) + 1)
	if (err != nil && !errors.Is(err, io.EOF)) || len(entries) != len(roles) {
		return nil, errDirectory
	}
	files := make(map[string]bool, len(entries))
	for _, entry := range entries {
		files[entry.Name()] = entry.Type().IsRegular()
	}

	keys := make([]*ecdsa.PublicKey, 0, len(roles))
	seen := make(map[[32]byte]bool, len(roles))
	for i, r := range roles {
		name := r.stem + ".csr"
		if !files[name] {
			return nil, errDirectory
		}
		data, err := readCSR(root, name)
		if err != nil {
			return nil, err
		}
		if digest(data) != pins[i] {
			return nil, errRequest
		}
		key, id, err := checkRequest(data, r)
		if err != nil || seen[id] {
			return nil, errRequest
		}
		keys = append(keys, key)
		seen[id] = true
	}
	return keys, nil
}

func readCSR(root *os.Root, name string) ([]byte, error) {
	original, err := root.Lstat(name)
	if err != nil || !original.Mode().IsRegular() || original.Size() <= 0 || original.Size() > maxCSRBytes {
		return nil, errDirectory
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, errDirectory
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(original, opened) {
		return nil, errDirectory
	}
	data, err := io.ReadAll(io.LimitReader(file, maxCSRBytes+1))
	if err != nil || int64(len(data)) != original.Size() {
		return nil, errDirectory
	}
	return data, nil
}

func receipt(der []byte) certReceipt {
	return certReceipt{
		PEM:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		DERSHA256: digest(der),
	}
}

func keyIdentifier(key *ecdsa.PublicKey) []byte {
	sum := sha256.Sum256(elliptic.Marshal(elliptic.P256(), key.X, key.Y))
	return sum[:20]
}

func modeSpec(mode string) ([]role, time.Duration, bool) {
	switch mode {
	case "gateway":
		return []role{
			{"admin-server", "admin.frontera.internal"},
			{"staff-server", "staff.frontera.internal"},
			{"employee-server", "employee.frontera.internal"},
		}, lifetime, true
	case "milepost":
		return []role{{stem: "admin-client"}, {stem: "staff-client"}}, lifetime, true
	case "gateway-staff":
		return []role{
			{"admin-server", "admin.frontera.internal"},
			{"staff-server", "staff.frontera.internal"},
		}, serviceLifetime, true
	case "milepost-staff":
		return []role{{stem: "admin-client"}, {stem: "staff-client"}}, serviceLifetime, true
	default:
		return nil, 0, false
	}
}

func issue(mode string, roles []role, keys []*ecdsa.PublicKey, now time.Time) (*batchReceipt, error) {
	expected, ttl, ok := modeSpec(mode)
	if !ok || len(roles) != len(expected) || len(keys) != len(expected) {
		return nil, errIssue
	}
	for i := range expected {
		if roles[i] != expected[i] || keys[i] == nil {
			return nil, errIssue
		}
	}
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errIssue
	}
	start := now.UTC().Truncate(time.Second)
	common := x509.Certificate{
		NotBefore:             start,
		NotAfter:              start.Add(ttl),
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		BasicConstraintsValid: true,
		ExtKeyUsage:           []x509.ExtKeyUsage{roles[0].purpose()},
	}
	root := common
	root.Subject = pkix.Name{CommonName: "Frontera pilot " + mode + " issuer"}
	root.IsCA = true
	root.MaxPathLenZero = true
	root.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	root.SubjectKeyId = keyIdentifier(&issuerKey.PublicKey)
	root.AuthorityKeyId = root.SubjectKeyId
	rootDER, err := x509.CreateCertificate(rand.Reader, &root, &root, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		return nil, errIssue
	}

	result := &batchReceipt{Mode: mode, Root: receipt(rootDER), Leaves: make([]leafReceipt, 0, len(roles))}
	for i, r := range roles {
		leaf := common
		leaf.Subject = pkix.Name{CommonName: r.stem}
		leaf.KeyUsage = x509.KeyUsageDigitalSignature
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{r.purpose()}
		leaf.SubjectKeyId = keyIdentifier(keys[i])
		leaf.AuthorityKeyId = root.SubjectKeyId
		if r.dns != "" {
			leaf.DNSNames = []string{r.dns}
		}
		der, err := x509.CreateCertificate(rand.Reader, &leaf, &root, keys[i], issuerKey)
		if err != nil {
			return nil, errIssue
		}
		result.Leaves = append(result.Leaves, leafReceipt{Stem: r.stem, certReceipt: receipt(der)})
	}
	return result, nil
}

func run(args []string, out io.Writer) error {
	if len(args) < 2 {
		return errors.New(usage)
	}
	roles, _, ok := modeSpec(args[0])
	if !ok {
		return errors.New(usage)
	}
	pins := args[2:]
	if len(pins) != len(roles) {
		return errors.New(usage)
	}
	for _, pin := range pins {
		if len(pin) != sha256.Size*2 {
			return errPins
		}
		var decoded [sha256.Size]byte
		if _, err := hex.Decode(decoded[:], []byte(pin)); err != nil ||
			hex.EncodeToString(decoded[:]) != pin || decoded == [sha256.Size]byte{} {
			return errPins
		}
	}
	keys, err := loadRequests(args[1], roles, pins)
	if err != nil {
		return err
	}
	batch, err := issue(args[0], roles, keys, time.Now())
	if err != nil {
		return err
	}
	if err := json.NewEncoder(out).Encode(batch); err != nil {
		return errOutput
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
