package tunnel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"strconv"
	"unicode/utf8"
)

const (
	maxSignedBodyBytes     = 4096
	maxSignedEnvelopeBytes = 8192
)

// VerifySigned strictly parses a size-bounded Signed JSON envelope, verifies the
// canonical non-small-order Ed25519 signature over the decoded raw JSON body bytes
// BEFORE body JSON parsing, validates UTF-8 on the authenticated body, and returns
// a fresh copy of the verified raw JSON body bytes.
func VerifySigned(pub ed25519.PublicKey, rawEnvelope []byte) ([]byte, error) {
	if err := validateEd25519PublicKey(pub); err != nil {
		return nil, ErrInvalidKey
	}
	bodyBytes, sigBytes, err := parseSignedEnvelope(rawEnvelope)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, bodyBytes, sigBytes) {
		return nil, ErrInvalidSignature
	}
	if !utf8.Valid(bodyBytes) {
		return nil, ErrMalformedPayload
	}
	return bodyBytes, nil
}

// SignPayload marshals payload to JSON and wraps it in a Signed JSON envelope
// using the caller's Ed25519 private key (intended for endpoint challenge/stop signing).
func SignPayload(priv ed25519.PrivateKey, payload any) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidKey
	}
	if err := validateEd25519PublicKey(priv[32:]); err != nil {
		return nil, ErrInvalidKey
	}
	_, _, wireBytes, err := signJSON(priv, payload)
	return wireBytes, err
}

func signJSON(priv ed25519.PrivateKey, payload any) (Signed, []byte, []byte, error) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return Signed{}, nil, nil, err
	}
	sig := ed25519.Sign(priv, bodyBytes)
	signed := Signed{
		Body:      encodeB64URL(bodyBytes),
		Signature: encodeB64URL(sig),
	}
	wireBytes, err := json.Marshal(signed)
	if err != nil {
		return Signed{}, nil, nil, err
	}
	return signed, bodyBytes, wireBytes, nil
}

func parseSignedEnvelope(raw []byte) ([]byte, []byte, error) {
	if len(raw) == 0 || len(raw) > maxSignedEnvelopeBytes || !utf8.Valid(raw) {
		return nil, nil, ErrMalformedEnvelope
	}
	fields, err := decodeStrictObject(raw, "body", "signature")
	if err != nil {
		return nil, nil, ErrMalformedEnvelope
	}
	var bodyB64, sigB64 string
	if err := unmarshalStrictString(fields["body"], &bodyB64); err != nil || bodyB64 == "" {
		return nil, nil, ErrMalformedEnvelope
	}
	if err := unmarshalStrictString(fields["signature"], &sigB64); err != nil || sigB64 == "" {
		return nil, nil, ErrMalformedEnvelope
	}
	bodyBytes, err := decodeB64URLBounded(bodyB64, maxSignedBodyBytes)
	if err != nil || len(bodyBytes) == 0 {
		return nil, nil, ErrMalformedEnvelope
	}
	sigBytes, err := decodeB64URLFixed(sigB64, ed25519.SignatureSize)
	if err != nil {
		return nil, nil, ErrMalformedEnvelope
	}
	return bodyBytes, sigBytes, nil
}

func parseLeaseChallengeStrict(bodyBytes []byte) (LeaseChallenge, []byte, []byte, error) {
	if len(bodyBytes) == 0 || len(bodyBytes) > maxSignedBodyBytes || !utf8.Valid(bodyBytes) {
		return LeaseChallenge{}, nil, nil, ErrMalformedPayload
	}
	fields, err := decodeStrictObject(bodyBytes, "type", "digest", "role", "seq", "nonce")
	if err != nil {
		return LeaseChallenge{}, nil, nil, ErrMalformedPayload
	}
	var typ, digestB64, roleStr, nonceB64 string
	if err := unmarshalStrictString(fields["type"], &typ); err != nil || typ != TypeChallenge {
		return LeaseChallenge{}, nil, nil, ErrMalformedPayload
	}
	if err := unmarshalStrictString(fields["digest"], &digestB64); err != nil {
		return LeaseChallenge{}, nil, nil, ErrMalformedPayload
	}
	if err := unmarshalStrictString(fields["role"], &roleStr); err != nil {
		return LeaseChallenge{}, nil, nil, ErrMalformedPayload
	}
	role := Role(roleStr)
	if role != RoleViewer && role != RoleHost {
		return LeaseChallenge{}, nil, nil, ErrMalformedPayload
	}
	seq, err := parseStrictJSSafePositiveUint64(fields["seq"])
	if err != nil {
		return LeaseChallenge{}, nil, nil, ErrMalformedPayload
	}
	if err := unmarshalStrictString(fields["nonce"], &nonceB64); err != nil {
		return LeaseChallenge{}, nil, nil, ErrMalformedPayload
	}
	rawDigest, err := decodeB64URLFixed(digestB64, 32)
	if err != nil {
		return LeaseChallenge{}, nil, nil, ErrMalformedPayload
	}
	rawNonce, err := decodeB64URLFixed(nonceB64, 32)
	if err != nil {
		return LeaseChallenge{}, nil, nil, ErrMalformedPayload
	}
	return LeaseChallenge{
		Type:   typ,
		Digest: digestB64,
		Role:   role,
		Seq:    seq,
		Nonce:  nonceB64,
	}, rawDigest, rawNonce, nil
}

func parseStopConfirmationStrict(bodyBytes []byte) ([]byte, []byte, error) {
	if len(bodyBytes) == 0 || len(bodyBytes) > maxSignedBodyBytes || !utf8.Valid(bodyBytes) {
		return nil, nil, ErrMalformedPayload
	}
	fields, err := decodeStrictObject(bodyBytes, "type", "digest", "challenge")
	if err != nil {
		return nil, nil, ErrMalformedPayload
	}
	var typ, digestB64, challengeB64 string
	if err := unmarshalStrictString(fields["type"], &typ); err != nil || typ != TypeStopped {
		return nil, nil, ErrMalformedPayload
	}
	if err := unmarshalStrictString(fields["digest"], &digestB64); err != nil {
		return nil, nil, ErrMalformedPayload
	}
	if err := unmarshalStrictString(fields["challenge"], &challengeB64); err != nil {
		return nil, nil, ErrMalformedPayload
	}
	rawDigest, err := decodeB64URLFixed(digestB64, 32)
	if err != nil {
		return nil, nil, ErrMalformedPayload
	}
	rawChallenge, err := decodeB64URLFixed(challengeB64, 32)
	if err != nil {
		return nil, nil, ErrMalformedPayload
	}
	return rawDigest, rawChallenge, nil
}

func decodeStrictObject(data []byte, requiredKeys ...string) (map[string]json.RawMessage, error) {
	if len(data) == 0 || len(data) > maxSignedEnvelopeBytes || !utf8.Valid(data) {
		return nil, ErrMalformedPayload
	}
	allowed := make(map[string]struct{}, len(requiredKeys))
	for _, k := range requiredKeys {
		allowed[k] = struct{}{}
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, ErrMalformedPayload
	}

	out := make(map[string]json.RawMessage, len(requiredKeys))
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, ErrMalformedPayload
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, ErrMalformedPayload
		}
		if _, ok := allowed[key]; !ok {
			return nil, ErrMalformedPayload
		}
		if _, exists := out[key]; exists {
			return nil, ErrMalformedPayload
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, ErrMalformedPayload
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return nil, ErrMalformedPayload
		}
		out[key] = trimmed
	}

	endTok, err := dec.Token()
	if err != nil || endTok != json.Delim('}') {
		return nil, ErrMalformedPayload
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrMalformedPayload
	}
	if len(out) != len(requiredKeys) {
		return nil, ErrMalformedPayload
	}
	return out, nil
}

func unmarshalStrictString(raw json.RawMessage, dst *string) error {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' || !utf8.Valid(raw) {
		return ErrMalformedPayload
	}
	if hasUnpairedSurrogateEscape(raw[1 : len(raw)-1]) {
		return ErrMalformedPayload
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return ErrMalformedPayload
	}
	if !utf8.ValidString(*dst) {
		return ErrMalformedPayload
	}
	return nil
}

func hasUnpairedSurrogateEscape(s []byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			continue
		}
		i++
		if i >= len(s) {
			return true
		}
		if s[i] != 'u' {
			continue
		}
		if i+4 >= len(s) {
			return true
		}
		u1, ok := parseHex4(s[i+1 : i+5])
		if !ok {
			return true
		}
		i += 4
		if u1 >= 0xDC00 && u1 <= 0xDFFF {
			return true
		}
		if u1 >= 0xD800 && u1 <= 0xDBFF {
			if i+6 >= len(s) || s[i+1] != '\\' || s[i+2] != 'u' {
				return true
			}
			u2, ok := parseHex4(s[i+3 : i+7])
			if !ok || u2 < 0xDC00 || u2 > 0xDFFF {
				return true
			}
			i += 6
		}
	}
	return false
}

func parseHex4(b []byte) (uint16, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var v uint16
	for i := 0; i < 4; i++ {
		v <<= 4
		c := b[i]
		switch {
		case c >= '0' && c <= '9':
			v |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			v |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= uint16(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

func parseStrictJSSafePositiveUint64(raw []byte) (uint64, error) {
	// maxJSSafeInt (9007199254740991) has 16 decimal digits.
	if len(raw) == 0 || len(raw) > 16 || raw[0] == '0' {
		return 0, ErrMalformedPayload
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, ErrMalformedPayload
		}
	}
	v, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil || v == 0 || v > uint64(maxJSSafeInt) {
		return 0, ErrMalformedPayload
	}
	return v, nil
}

func computeTicketDigest(sid [16]byte, role Role, lane Lane, rawTicket []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("frontera-ticket-v2\x00"))
	h.Write(sid[:])
	h.Write([]byte(role))
	h.Write([]byte{0})
	h.Write([]byte(lane))
	h.Write([]byte{0})
	h.Write(rawTicket)
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

func encodeB64URL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeB64URLBounded(s string, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, ErrMalformedPayload
	}
	maxEncLen := base64.RawURLEncoding.EncodedLen(maxBytes)
	if len(s) == 0 || len(s) > maxEncLen || len(s)%4 == 1 {
		return nil, ErrMalformedPayload
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) > maxBytes {
		return nil, ErrMalformedPayload
	}
	if base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, ErrMalformedPayload
	}
	return b, nil
}

func decodeB64URLFixed(s string, size int) ([]byte, error) {
	if size <= 0 || len(s) != base64.RawURLEncoding.EncodedLen(size) {
		return nil, ErrMalformedPayload
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != size {
		return nil, ErrMalformedPayload
	}
	if base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, ErrMalformedPayload
	}
	return b, nil
}

func (a *Authority) signDirect(r DirectRecord) ([]byte, error) {
	if r.Role != DirectAuthority || (r.Op != DirectStop && r.Op != DirectEnded) {
		return nil, ErrMalformedPayload
	}
	text, err := r.SigningBytes()
	if err != nil {
		return nil, err
	}
	r.Signature = ed25519.Sign(a.priv, text)
	return r.Encode()
}
