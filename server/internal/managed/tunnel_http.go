package managed

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Seckcey/frontera/server/internal/tunnel"
)

const (
	staffTunnelPath             = "/v2/milepost"
	staffTunnelProtocol         = "frontera-staff-tunnel-v2"
	staffTunnelUnavailableState = "unavailable"
	staffTunnelBodyLimit        = 4096
	staffTunnelKeyBytes         = 32
	staffTunnelMaxFields        = 15
)

type staffTunnelRequest struct {
	fleet    bool // private registration_open only
	prepare  bool // private status from Check or Open
	wakeHint bool // private bridge opts into the extended poll response
	milepostRequest
	kx                [staffTunnelKeyBytes]byte
	sign              [staffTunnelKeyBytes]byte
	lease             [staffTunnelKeyBytes]byte
	nonce             [staffTunnelKeyBytes]byte
	retiredGeneration uint64
	payload           tunnel.Payload // Of a session that follows the Windows screen. Everything else names none.
	candidate         [staffTunnelKeyBytes]byte
	consoleState      string
	admissionRevision uint64
	reportSeq         uint64
}

type staffTunnelResponse struct {
	issuerMs          int64                            // Private HTTP metadata, never a JSON field.
	Protocol          string                           `json:"protocol"`
	State             string                           `json:"state"`
	Binding           string                           `json:"binding,omitempty"`
	Attempt           string                           `json:"attempt,omitempty"`
	StaffID           StaffID                          `json:"user_id,omitempty"`
	Role              Role                             `json:"role,omitempty"`
	Challenge         string                           `json:"challenge,omitempty"`
	Session           string                           `json:"session,omitempty"`
	Registration      *staffTunnelRegistrationResponse `json:"registration,omitempty"`
	Bootstrap         *staffTunnelBootstrap            `json:"bootstrap,omitempty"`
	Lease             string                           `json:"lease,omitempty"`
	Nonce             string                           `json:"nonce,omitempty"`
	Generation        uint64                           `json:"generation,omitempty"`
	RetiredGeneration uint64                           `json:"retired_generation,omitempty"`
	Payload           tunnel.Payload                   `json:"payload,omitempty"`
	CandidateSHA256   string                           `json:"candidate_sha256,omitempty"`
	ConsoleState      string                           `json:"console_state,omitempty"`
	AdmissionRevision uint64                           `json:"admission_revision,omitempty"`
	ReportSeq         uint64                           `json:"report_seq,omitempty"`
	WakePending       *bool                            `json:"wake_pending,omitempty"`
}

func staffTunnelLeaseDeviceOp(op string) bool {
	return op == "poll" || op == "registration_open" || op == "registration_status" || op == "console_locked"
}

type staffTunnelRegistrationResponse struct {
	Binding            string         `json:"binding"`
	Nonce              string         `json:"nonce"`
	RegisterByMs       int64          `json:"registerByMs"`
	AuthorityPublicKey string         `json:"authorityPublicKey"`
	HardExpiryMs       int64          `json:"hardExpiryMs"`
	ViewerOrigin       string         `json:"viewerOrigin"`
	HostOrigin         string         `json:"hostOrigin"`
	HostSocketTarget   string         `json:"hostSocketTarget"`
	Payload            tunnel.Payload `json:"payload,omitempty"`
	AdmissionRevision  uint64         `json:"admission_revision,omitempty"`
}

type staffTunnelTickets struct {
	Control string `json:"control"`
	Media   string `json:"media"`
}

type staffTunnelBootstrap struct {
	Role               string             `json:"role"`
	SID                string             `json:"sid"`
	Binding            string             `json:"binding"`
	Purpose            string             `json:"purpose"`
	ViewerOrigin       string             `json:"viewerOrigin"`
	HostOrigin         string             `json:"hostOrigin"`
	SourceOrigin       string             `json:"sourceOrigin"`
	SocketTarget       string             `json:"socketTarget"`
	AuthorityPublicKey string             `json:"authorityPublicKey"`
	HardExpiryMs       int64              `json:"hardExpiryMs"`
	Tickets            staffTunnelTickets `json:"tickets"`
	Payload            tunnel.Payload     `json:"payload,omitempty"`
}

type staffTunnelHandler struct {
	authorization []byte
	apply         func(context.Context, staffTunnelRequest) staffTunnelResponse
}

func staffTunnelHTTP(secret string, apply func(context.Context, staffTunnelRequest) staffTunnelResponse) (http.Handler, error) {
	var raw [milepostSecretBytes]byte
	if !decodeMilepostHex(secret, raw[:]) || raw == [milepostSecretBytes]byte{} {
		return nil, errors.New("invalid staff tunnel adapter secret")
	}
	if apply == nil {
		return nil, errors.New("staff tunnel apply handler is required")
	}
	return &staffTunnelHandler{
		authorization: []byte("Bearer " + secret),
		apply:         apply,
	}, nil
}

func (h *staffTunnelHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	unavailable := staffTunnelResponse{
		Protocol: staffTunnelProtocol,
		State:    staffTunnelUnavailableState,
	}
	switch {
	case r.RequestURI != staffTunnelPath ||
		r.URL == nil || r.URL.IsAbs() || r.URL.Host != "" || r.URL.Opaque != "" || r.URL.User != nil ||
		r.URL.Path != staffTunnelPath ||
		(r.URL.RawPath != "" && r.URL.RawPath != staffTunnelPath) ||
		r.URL.EscapedPath() != staffTunnelPath ||
		r.URL.RawQuery != "" || r.URL.ForceQuery ||
		r.URL.Fragment != "" || r.URL.RawFragment != "":
		writeStaffTunnelResponse(w, http.StatusNotFound, unavailable)
		return
	case r.Method != http.MethodPost:
		w.Header().Set("Allow", http.MethodPost)
		writeStaffTunnelResponse(w, http.StatusMethodNotAllowed, unavailable)
		return
	case hasDisallowedStaffTunnelHeader(r.Header) || len(r.Trailer) != 0:
		writeStaffTunnelResponse(w, http.StatusForbidden, unavailable)
		return
	}
	authorization := r.Header.Values("Authorization")
	if len(authorization) != 1 ||
		subtle.ConstantTimeCompare([]byte(authorization[0]), h.authorization) != 1 {
		writeStaffTunnelResponse(w, http.StatusUnauthorized, unavailable)
		return
	}
	mediaType := r.Header.Values("Content-Type")
	if len(mediaType) != 1 || mediaType[0] != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
		writeStaffTunnelResponse(w, http.StatusUnsupportedMediaType, unavailable)
		return
	}
	if r.Body == nil {
		writeStaffTunnelResponse(w, http.StatusBadRequest, unavailable)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, staffTunnelBodyLimit))
	if err != nil {
		status := http.StatusBadRequest
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		writeStaffTunnelResponse(w, status, unavailable)
		return
	}
	if len(r.Trailer) != 0 {
		writeStaffTunnelResponse(w, http.StatusForbidden, unavailable)
		return
	}
	request, ok := parseStaffTunnelRequest(body)
	if !ok {
		writeStaffTunnelResponse(w, http.StatusBadRequest, unavailable)
		return
	}
	writeStaffTunnelResponse(w, http.StatusOK, h.apply(r.Context(), request))
}

func writeStaffTunnelResponse(w http.ResponseWriter, status int, response staffTunnelResponse) {
	if response.State == "" || response.State == staffTunnelUnavailableState {
		response = staffTunnelResponse{
			Protocol: staffTunnelProtocol,
			State:    staffTunnelUnavailableState,
		}
	} else {
		response.Protocol = staffTunnelProtocol
		if response.issuerMs > 0 {
			w.Header().Set("X-Frontera-Time-Ms", strconv.FormatInt(response.issuerMs, 10))
		}
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(response)
}

func hasDisallowedStaffTunnelHeader(header http.Header) bool {
	for name, values := range header {
		lower := strings.ReplaceAll(strings.ToLower(name), "_", "-")
		switch {
		case lower == "trailer":
			return true
		case lower == "cookie", lower == "cookie2", lower == "set-cookie":
			return true
		case lower == "origin", lower == "referer", lower == "referrer", lower == "x-requested-with":
			return true
		case strings.HasPrefix(lower, "sec-"), strings.HasPrefix(lower, "access-control-"):
			return true
		case lower == "forwarded", lower == "via", lower == "cdn-loop",
			lower == "true-client-ip", lower == "fastly-client-ip",
			lower == "x-real-ip", lower == "x-client-ip", lower == "x-cluster-client-ip",
			lower == "x-forwarded", strings.HasPrefix(lower, "x-forwarded-"),
			strings.HasPrefix(lower, "x-original-"), strings.HasPrefix(lower, "x-rewrite-"),
			lower == "tailscale", strings.HasPrefix(lower, "tailscale-"), strings.HasPrefix(lower, "x-tailscale-"):
			return true
		case strings.HasPrefix(lower, "cf-"):
			return true
		case lower == "proxy", strings.HasPrefix(lower, "proxy-"), strings.HasPrefix(lower, "x-proxy-"):
			return true
		case lower == "upgrade", lower == "upgrade-insecure-requests", lower == "http2-settings":
			return true
		case lower == "connection":
			for _, value := range values {
				for part := range strings.SplitSeq(value, ",") {
					token := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(part)), "_", "-")
					if token == "upgrade" || token == "http2-settings" || token == "trailer" || token == "trailers" {
						return true
					}
				}
			}
		}
	}
	return false
}

func parseStaffTunnelRequest(body []byte) (staffTunnelRequest, bool) {
	if !utf8.Valid(body) {
		return staffTunnelRequest{}, false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return staffTunnelRequest{}, false
	}
	fields := make(map[string]json.RawMessage, staffTunnelMaxFields)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || len(fields) >= staffTunnelMaxFields || fields[key] != nil {
			return staffTunnelRequest{}, false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return staffTunnelRequest{}, false
		}
		fields[key] = value
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return staffTunnelRequest{}, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return staffTunnelRequest{}, false
	}

	var protocol string
	if !unmarshalStaffTunnelString(fields["protocol"], &protocol) || protocol != staffTunnelProtocol {
		return staffTunnelRequest{}, false
	}
	var request staffTunnelRequest
	if !unmarshalStaffTunnelString(fields["op"], &request.op) {
		return staffTunnelRequest{}, false
	}
	request.enrollment.Destination = Destination{
		TenantID: positiveMilepostID(fields["tenant_id"]),
		ClientID: positiveMilepostID(fields["client_id"]),
		AgentID:  positiveMilepostID(fields["agent_id"]),
	}
	if request.op == "revoke" {
		d := request.enrollment.Destination
		n := 3
		if d.ClientID > 0 {
			n++
		}
		if d.AgentID > 0 {
			n++
		}
		if d.TenantID <= 0 || len(fields) != n || (d.AgentID > 0 && d.ClientID == 0) {
			return staffTunnelRequest{}, false
		}
		return request, true
	}
	request.enrollment.Generation = uint64(positiveMilepostID(fields["generation"]))
	if !request.enrollment.Destination.valid() || request.enrollment.Generation == 0 ||
		(staffTunnelLeaseDeviceOp(request.op) && request.enrollment.Generation > 1<<60) {
		return staffTunnelRequest{}, false
	}

	fieldCount := 6
	if !staffTunnelLeaseDeviceOp(request.op) {
		request.actor = StaffID(positiveMilepostID(fields["user_id"]))
		var role string
		if request.actor == 0 || !unmarshalStaffTunnelString(fields["role"], &role) {
			return staffTunnelRequest{}, false
		}
		request.role = Role(role)
		if request.role != RoleAdmin && request.role != RoleTech {
			return staffTunnelRequest{}, false
		}
		fieldCount += 2
	}

	if raw, present := fields["payload"]; present {
		var payload string
		if !unmarshalStaffTunnelString(raw, &payload) || !tunnel.Payload(payload).Console() {
			return staffTunnelRequest{}, false
		}
		request.payload = tunnel.Payload(payload)
		fieldCount++
		switch request.op {
		case "registration_open":
			if flag, ok := fields["fleet"]; ok {
				if string(flag) != "true" {
					return staffTunnelRequest{}, false
				}
				request.fleet = true
				fieldCount++
			}
			if !unmarshalStaffTunnelHexNonzero(fields["candidate_sha256"], request.candidate[:]) {
				return staffTunnelRequest{}, false
			}
			fieldCount++
		case "poll":
			if flag, ok := fields["wake_hint"]; ok {
				if string(flag) != "true" {
					return staffTunnelRequest{}, false
				}
				request.wakeHint = true
				fieldCount++
			}
			request.admissionRevision = uint64(positiveMilepostID(fields["admission_revision"]))
			request.reportSeq = uint64(positiveMilepostID(fields["report_seq"]))
			if !unmarshalStaffTunnelString(fields["console_state"], &request.consoleState) || !validStaffTunnelConsoleState(request.consoleState) ||
				request.admissionRevision == 0 || request.reportSeq == 0 {
				return staffTunnelRequest{}, false
			}
			fieldCount += 3
			if request.consoleState == staffTunnelConsoleStarting || request.consoleState == staffTunnelConsoleActive { // Which one.
				if !unmarshalStaffTunnelHexNonzero(fields["attempt"], request.attempt[:]) {
					return staffTunnelRequest{}, false
				}
				fieldCount++
			}
		case "connect":
			request.admissionRevision = uint64(positiveMilepostID(fields["admission_revision"]))
			if request.admissionRevision == 0 {
				return staffTunnelRequest{}, false
			}
			fieldCount++
		case "prove", "register_host", "challenge_media", "renew_media", "progress", "viewer":
		default: // The others clean up or ask in general. They mean the same for both kinds.
			return staffTunnelRequest{}, false
		}
	}

	switch request.op {
	case "console_locked":
		// Only the authenticated device identity and generation. No keys or staff fields.
	case "poll":
		if !request.parsePublicKey(fields["public_key"]) ||
			!unmarshalStaffTunnelHexNonzero(fields["lease"], request.lease[:]) {
			return staffTunnelRequest{}, false
		}
		fieldCount += 2
	case "registration_open", "registration_status":
		if !request.parsePublicKey(fields["public_key"]) ||
			!unmarshalStaffTunnelHexNonzero(fields["nonce"], request.nonce[:]) {
			return staffTunnelRequest{}, false
		}
		fieldCount += 2
		if request.op == "registration_status" {
			request.retiredGeneration = uint64(positiveMilepostID(fields["retired_generation"]))
			if request.retiredGeneration == 0 || request.retiredGeneration > 1<<60 ||
				!unmarshalStaffTunnelHexNonzero(fields["lease"], request.lease[:]) {
				return staffTunnelRequest{}, false
			}
			fieldCount += 2
		}
	case "status":
		if flag, ok := fields["prepare"]; ok {
			if string(flag) != "true" {
				return staffTunnelRequest{}, false
			}
			request.prepare = true
			fieldCount++
		}
	case "connect":
		if !unmarshalStaffTunnelHexNonzero(fields["binding"], request.enrollment.DeviceKeyHash[:]) {
			return staffTunnelRequest{}, false
		}
		fieldCount++
	case "prove":
		if !request.parsePublicKey(fields["public_key"]) ||
			!unmarshalStaffTunnelHexNonzero(fields["attempt"], request.attempt[:]) ||
			!unmarshalStaffTunnelHexNonzero(fields["signature"], request.signature[:]) {
			return staffTunnelRequest{}, false
		}
		fieldCount += 3
	case "register_host":
		if !request.parsePublicKey(fields["public_key"]) ||
			!unmarshalStaffTunnelHexNonzero(fields["attempt"], request.attempt[:]) ||
			!unmarshalStaffTunnelSession(fields["session"], &request.session) ||
			!request.parseKeys(fields["kx"], fields["sign"]) ||
			!unmarshalStaffTunnelHexNonzero(fields["signature"], request.signature[:]) {
			return staffTunnelRequest{}, false
		}
		fieldCount += 6
	case "progress", "stop":
		if !unmarshalStaffTunnelHexNonzero(fields["binding"], request.enrollment.DeviceKeyHash[:]) ||
			!unmarshalStaffTunnelHexNonzero(fields["attempt"], request.attempt[:]) {
			return staffTunnelRequest{}, false
		}
		fieldCount += 2
	case "viewer":
		if !unmarshalStaffTunnelHexNonzero(fields["binding"], request.enrollment.DeviceKeyHash[:]) ||
			!unmarshalStaffTunnelHexNonzero(fields["attempt"], request.attempt[:]) ||
			!request.parseKeys(fields["kx"], fields["sign"]) {
			return staffTunnelRequest{}, false
		}
		fieldCount += 4
	case "challenge_media":
		if !request.parsePublicKey(fields["public_key"]) ||
			!unmarshalStaffTunnelHexNonzero(fields["attempt"], request.attempt[:]) ||
			!unmarshalStaffTunnelSession(fields["session"], &request.session) {
			return staffTunnelRequest{}, false
		}
		fieldCount += 3
	case "renew_media":
		if !request.parsePublicKey(fields["public_key"]) ||
			!unmarshalStaffTunnelHexNonzero(fields["attempt"], request.attempt[:]) ||
			!unmarshalStaffTunnelSession(fields["session"], &request.session) ||
			!unmarshalStaffTunnelHexNonzero(fields["signature"], request.signature[:]) {
			return staffTunnelRequest{}, false
		}
		fieldCount += 4
	default:
		return staffTunnelRequest{}, false
	}
	return request, len(fields) == fieldCount
}

func (r *staffTunnelRequest) parseKeys(kxRaw, signRaw json.RawMessage) bool {
	return unmarshalStaffTunnelBase64(kxRaw, r.kx[:]) &&
		unmarshalStaffTunnelBase64(signRaw, r.sign[:]) &&
		r.kx != r.sign
}

func unmarshalStaffTunnelString(raw json.RawMessage, target *string) bool {
	return len(raw) >= 2 && raw[0] == '"' && json.Unmarshal(raw, target) == nil
}

func unmarshalStaffTunnelSession(raw json.RawMessage, target *string) bool {
	return unmarshalStaffTunnelString(raw, target) && validMilepostSession(*target)
}

func unmarshalStaffTunnelHexNonzero(raw json.RawMessage, target []byte) bool {
	if len(raw) < 2 || raw[0] != '"' || !unmarshalMilepostHex(raw, target) {
		return false
	}
	for _, b := range target {
		if b != 0 {
			return true
		}
	}
	return false
}

func unmarshalStaffTunnelBase64(raw json.RawMessage, target []byte) bool {
	var encoded string
	if !unmarshalStaffTunnelString(raw, &encoded) ||
		len(encoded) != base64.RawURLEncoding.EncodedLen(len(target)) {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) != len(target) {
		return false
	}
	nonzero := false
	for _, b := range decoded {
		if b != 0 {
			nonzero = true
			break
		}
	}
	if !nonzero {
		return false
	}
	copy(target, decoded)
	return true
}
