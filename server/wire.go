package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	maxSDPBytes   = 48 << 10
	maxFrameBytes = 64 << 10
)

type iceServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username"`
	Credential string   `json:"credential"`
}

type invitation struct {
	ID         string      `json:"id"`
	HostKey    string      `json:"hostKey"`
	ViewerKey  string      `json:"viewerKey"`
	Relay      bool        `json:"relay"`
	ICEServers []iceServer `json:"iceServers"`
}

type capabilities struct {
	Relay        bool   `json:"relay"`
	Pairing      string `json:"pairing,omitempty"`
	ViewerOrigin string `json:"viewerOrigin,omitempty"`
}

type pairedInvitation struct {
	ID           string `json:"id"`
	HostKey      string `json:"hostKey"`
	Relay        bool   `json:"relay"`
	PairCode     string `json:"pairCode"`
	ViewerOrigin string `json:"viewerOrigin"`
}

type viewerClaim struct {
	ID        string `json:"id"`
	ViewerKey string `json:"viewerKey"`
}

type joinedMessage struct {
	Type       string      `json:"type"`
	ID         string      `json:"id"`
	Role       string      `json:"role"`
	Technician string      `json:"technician"`
	Business   string      `json:"business"`
	Device     string      `json:"device"`
	Relay      bool        `json:"relay"`
	ICEServers []iceServer `json:"iceServers"`
}

type signalMessage struct {
	Type    string `json:"type"`
	SDP     string `json:"sdp,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
}

type leaseMessage struct {
	Type              string `json:"type"`
	ID                string `json:"id"`
	Seq               uint64 `json:"seq"`
	TTLMillis         int64  `json:"ttlMs"`
	OfferFingerprint  string `json:"offerFingerprint"`
	AnswerFingerprint string `json:"answerFingerprint"`
}

type endedMessage struct {
	Type      string `json:"type"`
	Confirmed bool   `json:"confirmed"`
	Reason    string `json:"reason"`
}

type command struct {
	kind        string
	id          string
	role        string
	key         string
	sdp         string
	fingerprint string
}

var invalidMessage = errors.New("invalid message")

func readObject(reader io.Reader) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(reader)
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, invalidMessage
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || fields[key] != nil {
			return nil, invalidMessage
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, invalidMessage
		}
		fields[key] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, invalidMessage
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalidMessage
	}
	return fields, nil
}

func readCommand(payload []byte) (command, error) {
	if !utf8.Valid(payload) {
		return command{}, invalidMessage
	}
	fields, err := readObject(bytes.NewReader(payload))
	if err != nil {
		return command{}, err
	}
	var cmd command
	if err := json.Unmarshal(fields["type"], &cmd.kind); err != nil {
		return command{}, invalidMessage
	}
	switch cmd.kind {
	case "join":
		if len(fields) != 4 || json.Unmarshal(fields["role"], &cmd.role) != nil ||
			json.Unmarshal(fields["id"], &cmd.id) != nil || json.Unmarshal(fields["key"], &cmd.key) != nil ||
			len(cmd.id) != tokenSize(16) || len(cmd.key) != tokenSize(32) {
			return command{}, invalidMessage
		}
	case "offer", "answer":
		if len(fields) != 2 || json.Unmarshal(fields["sdp"], &cmd.sdp) != nil {
			return command{}, invalidMessage
		}
		cmd.fingerprint, err = fingerprint(cmd.sdp)
		if err != nil {
			return command{}, err
		}
	case "decline", "interrupt", "stop", "stopped":
		if len(fields) != 1 {
			return command{}, invalidMessage
		}
	default:
		return command{}, invalidMessage
	}
	return cmd, nil
}

func fingerprint(sdp string) (string, error) {
	if len(sdp) == 0 || len(sdp) > maxSDPBytes {
		return "", invalidMessage
	}
	lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(sdp, "\r\n", "\n"), "\n"), "\n")
	if lines[0] != "v=0" {
		return "", invalidMessage
	}
	var pin string
	for _, line := range lines {
		if len(line) < 2 || line[1] != '=' || line[0] < 'a' || line[0] > 'z' ||
			strings.ContainsAny(line, "\r\x00") {
			return "", invalidMessage
		}
		if line[0] != 'a' {
			continue
		}
		name, value, ok := strings.Cut(line[2:], ":")
		if !strings.EqualFold(strings.TrimSpace(name), "fingerprint") {
			continue
		}
		parts := strings.Split(value, " ")
		if !ok || name != "fingerprint" || len(parts) != 2 || !strings.EqualFold(parts[0], "sha-256") ||
			!validFingerprint(parts[1]) {
			return "", invalidMessage
		}
		candidate := strings.ToUpper(parts[1])
		if pin != "" && pin != candidate {
			return "", invalidMessage
		}
		pin = candidate
	}
	if pin == "" {
		return "", invalidMessage
	}
	return pin, nil
}

func validFingerprint(value string) bool {
	parts := strings.Split(value, ":")
	if len(parts) != 32 {
		return false
	}
	for _, octet := range parts {
		if len(octet) != 2 {
			return false
		}
		if _, err := hex.DecodeString(octet); err != nil {
			return false
		}
	}
	return true
}
