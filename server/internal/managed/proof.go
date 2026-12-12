package managed

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
)

const (
	deviceProofDomain = "frontera-managed-device-proof-v1\x00"
	deviceScalarBytes = 32
	deviceKeyBytes    = 1 + 2*deviceScalarBytes
	deviceSigBytes    = 2 * deviceScalarBytes
)

type DeviceOperation byte

const (
	LaunchDeviceProof DeviceOperation = 1
	RenewDeviceProof  DeviceOperation = 2
)

// DeviceChallenge names the one operation the device is asked to authorize.
// Nonce is the launch ticket digest or the fresh random renewal nonce.
// SessionID is zero for launch and the raw session identifier for renewal.
type DeviceChallenge struct {
	Operation  DeviceOperation
	StaffID    StaffID
	Enrollment Enrollment
	SessionID  [sessionIDBytes]byte
	Nonce      [sha256.Size]byte
}

// SigningBytes returns the fixed-width transcript to hash with SHA-256 and
// sign. The domain and operation are followed by the staff, tenant, client,
// agent and generation as big-endian uint64 values, then the device key
// fingerprint, raw session ID and nonce.
func (c DeviceChallenge) SigningBytes() []byte {
	data := make([]byte, 0, len(deviceProofDomain)+1+5*8+sha256.Size+sessionIDBytes+sha256.Size)
	data = append(data, deviceProofDomain...)
	data = append(data, byte(c.Operation))
	for _, field := range [...]uint64{
		uint64(c.StaffID), uint64(c.Enrollment.TenantID), uint64(c.Enrollment.ClientID),
		uint64(c.Enrollment.AgentID), c.Enrollment.Generation,
	} {
		data = binary.BigEndian.AppendUint64(data, field)
	}
	data = append(data, c.Enrollment.DeviceKeyHash[:]...)
	data = append(data, c.SessionID[:]...)
	return append(data, c.Nonce[:]...)
}

// DeviceProof carries a 65-byte uncompressed SEC 1 P-256 public key and a
// 64-byte signature with the big-endian r and s scalars concatenated.
type DeviceProof struct {
	PublicKey []byte
	Signature []byte
}

func (p DeviceProof) verifies(challenge DeviceChallenge) bool {
	return p.verifiesTranscript(challenge.Enrollment.DeviceKeyHash, challenge.SigningBytes())
}

func (p DeviceProof) verifiesTranscript(keyHash [sha256.Size]byte, transcript []byte) bool {
	if len(p.PublicKey) != deviceKeyBytes || len(p.Signature) != deviceSigBytes {
		return false
	}
	var publicKey [deviceKeyBytes]byte
	copy(publicKey[:], p.PublicKey)
	if sha256.Sum256(publicKey[:]) != keyHash {
		return false
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), publicKey[:])
	if err != nil {
		return false
	}
	digest := sha256.Sum256(transcript)
	r := new(big.Int).SetBytes(p.Signature[:deviceScalarBytes])
	s := new(big.Int).SetBytes(p.Signature[deviceScalarBytes:])
	return ecdsa.Verify(key, digest[:], r, s)
}
