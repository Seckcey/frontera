package managed

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"
)

const (
	milepostPath         = "/v1/milepost"
	milepostBodyLimit    = 2048
	milepostSecretBytes  = 32
	milepostAttemptBytes = 16
)

type milepostRequest struct {
	op string
	milepostAccess
	publicKey [deviceKeyBytes]byte
	signature [deviceSigBytes]byte
	attempt   [milepostAttemptBytes]byte
	session   string
	authority [sha256.Size]byte
	expiresAt int64
}

func (r milepostRequest) assignmentOperation() bool {
	return strings.HasPrefix(r.op, "wfh_")
}

type milepostResponse struct {
	State     string  `json:"state"`
	Binding   string  `json:"binding,omitempty"`
	Attempt   string  `json:"attempt,omitempty"`
	StaffID   StaffID `json:"user_id,omitempty"`
	Authority string  `json:"authority,omitempty"`
	Challenge string  `json:"challenge,omitempty"`
	Session   string  `json:"session,omitempty"`
	HostKey   string  `json:"host_key,omitempty"`
	ViewerKey string  `json:"viewer_key,omitempty"`
}

func (h *milepostHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	unavailable := milepostResponse{State: "unavailable"}
	switch {
	case r.URL.EscapedPath() != milepostPath || r.URL.RawQuery != "" || r.URL.ForceQuery:
		writeMilepostResponse(w, http.StatusNotFound, unavailable)
		return
	case r.Method != http.MethodPost:
		w.Header().Set("Allow", http.MethodPost)
		writeMilepostResponse(w, http.StatusMethodNotAllowed, unavailable)
		return
	}
	authorization := r.Header.Values("Authorization")
	if len(authorization) != 1 ||
		subtle.ConstantTimeCompare([]byte(authorization[0]), h.authorization) != 1 {
		writeMilepostResponse(w, http.StatusUnauthorized, unavailable)
		return
	}
	mediaType := r.Header.Values("Content-Type")
	if len(mediaType) != 1 || mediaType[0] != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
		writeMilepostResponse(w, http.StatusUnsupportedMediaType, unavailable)
		return
	}
	if r.Body == nil {
		writeMilepostResponse(w, http.StatusBadRequest, unavailable)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, milepostBodyLimit))
	if err != nil {
		status := http.StatusBadRequest
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		writeMilepostResponse(w, status, unavailable)
		return
	}
	request, ok := parseMilepostRequest(body, h.media != nil, h.assignments != nil)
	if !ok {
		writeMilepostResponse(w, http.StatusBadRequest, unavailable)
		return
	}
	writeMilepostResponse(w, http.StatusOK, h.apply(r.Context(), request))
}

func writeMilepostResponse(w http.ResponseWriter, status int, response milepostResponse) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(response)
}

func parseMilepostRequest(body []byte, mediaEnabled, assignments bool) (milepostRequest, bool) {
	if !utf8.Valid(body) {
		return milepostRequest{}, false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return milepostRequest{}, false
	}
	const maxFields = 10
	fields := make(map[string]json.RawMessage, maxFields)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || len(fields) >= maxFields || fields[key] != nil {
			return milepostRequest{}, false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return milepostRequest{}, false
		}
		fields[key] = value
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return milepostRequest{}, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return milepostRequest{}, false
	}

	var request milepostRequest
	if json.Unmarshal(fields["op"], &request.op) != nil {
		return milepostRequest{}, false
	}
	if !mediaEnabled {
		switch request.op {
		case "prove_media", "viewer", "challenge_media", "renew_media":
			return milepostRequest{}, false
		}
	}
	request.enrollment.Destination = Destination{
		TenantID: positiveMilepostID(fields["tenant_id"]),
		ClientID: positiveMilepostID(fields["client_id"]),
		AgentID:  positiveMilepostID(fields["agent_id"]),
	}
	request.enrollment.Generation = uint64(positiveMilepostID(fields["generation"]))
	if !request.enrollment.Destination.valid() || request.enrollment.Generation == 0 {
		return milepostRequest{}, false
	}
	if request.assignmentOperation() {
		if !assignments || !request.parseAssignmentFields(fields) {
			return milepostRequest{}, false
		}
		return request, true
	}

	fieldCount := 5
	if request.op != "poll" {
		request.actor = StaffID(positiveMilepostID(fields["user_id"]))
		if request.actor == 0 || json.Unmarshal(fields["role"], &request.role) != nil ||
			(request.role != RoleAdmin && request.role != RoleTech) {
			return milepostRequest{}, false
		}
		fieldCount += 2
	}
	switch request.op {
	case "status":
	case "progress", "stop", "viewer":
		if !unmarshalMilepostHex(fields["attempt"], request.attempt[:]) ||
			request.attempt == [milepostAttemptBytes]byte{} {
			return milepostRequest{}, false
		}
		fieldCount++
		fallthrough
	case "connect":
		if !unmarshalMilepostHex(fields["binding"], request.enrollment.DeviceKeyHash[:]) ||
			request.enrollment.DeviceKeyHash == [sha256.Size]byte{} {
			return milepostRequest{}, false
		}
		fieldCount++
	case "challenge_media", "renew_media":
		if json.Unmarshal(fields["session"], &request.session) != nil || !validMilepostSession(request.session) {
			return milepostRequest{}, false
		}
		fieldCount++
		fallthrough
	case "prove", "prove_media", "poll":
		if request.op != "poll" && request.op != "challenge_media" {
			if !unmarshalMilepostHex(fields["signature"], request.signature[:]) {
				return milepostRequest{}, false
			}
			fieldCount++
		}
		if !request.parsePublicKey(fields["public_key"]) {
			return milepostRequest{}, false
		}
		fieldCount++
	default:
		return milepostRequest{}, false
	}
	return request, len(fields) == fieldCount
}

func (r *milepostRequest) parsePublicKey(raw json.RawMessage) bool {
	if !unmarshalMilepostHex(raw, r.publicKey[:]) {
		return false
	}
	if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), r.publicKey[:]); err != nil {
		return false
	}
	r.enrollment.DeviceKeyHash = sha256.Sum256(r.publicKey[:])
	return true
}

func validMilepostSession(id string) bool {
	if len(id) != base64.RawURLEncoding.EncodedLen(sessionIDBytes) {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
	var zero [sessionIDBytes]byte
	return err == nil && len(raw) == sessionIDBytes && !bytes.Equal(raw, zero[:])
}

func positiveMilepostID(raw json.RawMessage) int64 {
	var id int64
	if json.Unmarshal(raw, &id) != nil || id <= 0 {
		return 0
	}
	return id
}

func unmarshalMilepostHex(raw json.RawMessage, target []byte) bool {
	var value string
	return json.Unmarshal(raw, &value) == nil && decodeMilepostHex(value, target)
}

func decodeMilepostHex(value string, target []byte) bool {
	if len(value) != len(target)*2 {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	_, err := hex.Decode(target, []byte(value))
	return err == nil
}
