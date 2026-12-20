package tunnel

// FC03 wire contract. Relay admission, media decryption and state transitions
// are deliberately separate. Decoding alone never proves a signature or a tag.
import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

const (
	PayloadConsoleV3       Payload = "frontera_console_v3"
	DirectHeaderBytes              = 50
	DirectPieceHeaderBytes         = 182
	DirectReceiptBytes             = 149
	DirectWSS                      = 1
	DirectRTC                      = 2
	DirectReservedTURN             = 3
	directMaxNumber                = 1<<53 - 1
)

type DirectRole byte

const (
	DirectViewer    DirectRole = 1
	DirectHost      DirectRole = 2
	DirectAuthority DirectRole = 3
)

type DirectOp byte

const (
	DirectHello         DirectOp = 1
	DirectOpen          DirectOp = 2
	DirectOffer         DirectOp = 3
	DirectAnswer        DirectOp = 4
	DirectCandidate     DirectOp = 5
	DirectGathered      DirectOp = 6
	DirectProbe         DirectOp = 7
	DirectEchoProbe     DirectOp = 8
	DirectReady         DirectOp = 9
	DirectAbandon       DirectOp = 10
	DirectBarrier       DirectOp = 11
	DirectClear         DirectOp = 12
	DirectCopyFrom      DirectOp = 13
	DirectLeaseSeen     DirectOp = 14
	DirectPauseRequest  DirectOp = 15
	DirectPause         DirectOp = 16
	DirectResume        DirectOp = 17
	DirectInputRefused  DirectOp = 18
	DirectNeedWhole     DirectOp = 19
	DirectWssFrame      DirectOp = 20
	DirectAck           DirectOp = 21
	DirectPiece         DirectOp = 22
	DirectHint          DirectOp = 23
	DirectStop          DirectOp = 24
	DirectHostStopped   DirectOp = 25
	DirectViewerStopped DirectOp = 26
	DirectEnded         DirectOp = 27
	DirectVisibility    DirectOp = 28
)

// DirectRecord transmits only the fields named by its opcode in layout.
type DirectRecord struct {
	Op                                     DirectOp
	Role                                   DirectRole
	Features, Route, Reason, Recovery      uint8
	Codec, Flags                           uint8
	Chunk, Lifetime, Turn, Width           uint16
	Height, Config, Part, Count            uint16
	Settled                                uint16
	Epoch, Generation, Mapping, NextEpoch  uint32
	Request, Pause, Total                  uint32
	First, Index, Lease, Started           uint64
	Deadline, Ended                        uint64
	Digest, Screen, Fingerprint, Sdp       []byte
	OfferHash, Candidate, Token, Signature []byte
	Highest, Echo, Frame, Picture          []byte
	Proof, Base, WholeHash, Sealed         []byte
	Challenge, Evidence                    []byte
}

var errDirect = errors.New("invalid FC03 record")

// One layout for both directions. Check each length before slicing or copying.
type directCodec struct {
	read, failed bool
	b            []byte
}

func (c *directCodec) take(n int) []byte {
	if c.failed || n > len(c.b) {
		c.failed = true
		return nil
	}
	a := c.b[:n]
	c.b = c.b[n:]
	return a
}
func (c *directCodec) u8(p *byte) {
	if !c.read {
		c.b = append(c.b, *p)
	} else if a := c.take(1); a != nil {
		*p = a[0]
	}
}
func (c *directCodec) u16(p *uint16) {
	if !c.read {
		c.b = binary.BigEndian.AppendUint16(c.b, *p)
	} else if a := c.take(2); a != nil {
		*p = binary.BigEndian.Uint16(a)
	}

}
func (c *directCodec) u32(p *uint32) {
	if !c.read {
		c.b = binary.BigEndian.AppendUint32(c.b, *p)
	} else if a := c.take(4); a != nil {
		*p = binary.BigEndian.Uint32(a)
	}

}
func (c *directCodec) u64(p *uint64) {
	if !c.read {
		c.b = binary.BigEndian.AppendUint64(c.b, *p)
	} else if a := c.take(8); a != nil {
		*p = binary.BigEndian.Uint64(a)
	}
	if *p > directMaxNumber {
		c.failed = true
	}
}
func (c *directCodec) fixed(p *[]byte, n int) {
	if c.read {
		*p = bytes.Clone(c.take(n))
	} else if len(*p) != n {
		c.failed = true
	} else {
		c.b = append(c.b, (*p)...)
	}
}
func (c *directCodec) tail(p *[]byte, max, after int) {
	n := len(*p)
	if c.read {
		n = len(c.b) - after
	}
	if n < 0 || n > max {
		c.failed = true
		return
	}
	c.fixed(p, n)
}
func (r *DirectRecord) layout(c *directCodec) bool {
	c.fixed(&r.Digest, 32)
	c.u32(&r.Epoch)
	c.u32(&r.Generation)
	c.u32(&r.Mapping)
	endpoint := r.Role == DirectViewer || r.Role == DirectHost
	switch r.Op {
	case DirectHello:
		c.u8(&r.Features)
		c.u16(&r.Chunk)
		c.u16(&r.Lifetime)
		c.u16(&r.Turn)
		return endpoint
	case DirectOpen:
		c.u8(&r.Route)
		c.u64(&r.First)
		c.fixed(&r.Screen, 24)
		return r.Role == DirectHost
	case DirectOffer:
		c.fixed(&r.Fingerprint, 32)
		c.tail(&r.Sdp, 12288, 0)
		return r.Role == DirectHost
	case DirectAnswer:
		c.fixed(&r.OfferHash, 32)
		c.fixed(&r.Fingerprint, 32)
		c.tail(&r.Sdp, 12288, 0)
		return r.Role == DirectViewer
	case DirectCandidate:
		c.tail(&r.Candidate, 1024, 0)
		return endpoint
	case DirectGathered:

		return endpoint
	case DirectProbe:
		c.fixed(&r.Token, 32)
		c.fixed(&r.Signature, 64)
		return endpoint
	case DirectEchoProbe:
		c.fixed(&r.Token, 32)
		c.fixed(&r.Signature, 64)
		return endpoint
	case DirectReady:

		return r.Role == DirectViewer
	case DirectAbandon:
		c.u8(&r.Reason)
		return endpoint
	case DirectBarrier:
		c.u32(&r.NextEpoch)
		c.u8(&r.Route)
		c.fixed(&r.Highest, 24)
		return r.Role == DirectHost
	case DirectClear:
		c.u32(&r.NextEpoch)
		c.u8(&r.Route)
		c.fixed(&r.Highest, 24)
		c.fixed(&r.Signature, 64)
		return r.Role == DirectViewer
	case DirectCopyFrom:
		c.u64(&r.Index)
		return r.Role == DirectViewer
	case DirectLeaseSeen:
		c.u64(&r.Lease)
		return r.Role == DirectViewer
	case DirectVisibility:
		c.u8(&r.Flags)
		return r.Role == DirectViewer
	case DirectPauseRequest:
		c.u32(&r.Request)
		return r.Role == DirectViewer
	case DirectPause:
		c.u32(&r.Request)
		c.u32(&r.Pause)
		return r.Role == DirectHost
	case DirectResume:
		c.u32(&r.Pause)
		c.fixed(&r.Echo, 24)
		c.fixed(&r.Frame, 24)
		return r.Role == DirectHost
	case DirectInputRefused:
		c.u32(&r.Request)
		return r.Role == DirectHost
	case DirectNeedWhole:

		return r.Role == DirectViewer
	case DirectWssFrame:
		c.u32(&r.Pause)
		c.fixed(&r.Echo, 24)
		c.tail(&r.Picture, 245646, 0)
		return r.Role == DirectHost
	case DirectAck:
		c.u64(&r.Lease)
		c.u32(&r.Pause)
		c.u8(&r.Recovery)
		c.fixed(&r.Proof, 109)
		return r.Role == DirectViewer
	case DirectPiece:
		c.u64(&r.Lease)
		c.fixed(&r.Frame, 24)
		c.u16(&r.Width)
		c.u16(&r.Height)
		c.u8(&r.Codec)
		c.u16(&r.Config)
		c.u8(&r.Flags)
		c.fixed(&r.Base, 24)
		c.u32(&r.Total)
		c.u16(&r.Part)
		c.u16(&r.Count)
		c.fixed(&r.WholeHash, 32)
		c.fixed(&r.Echo, 24)
		c.u32(&r.Pause)
		c.tail(&r.Sealed, 916, 0)
		return r.Role == DirectHost
	case DirectHint:
		c.fixed(&r.Signature, 64)
		return endpoint
	case DirectStop:
		c.fixed(&r.Challenge, 32)
		c.u64(&r.Started)
		c.u64(&r.Deadline)
		c.fixed(&r.Signature, 64)
		return r.Role == DirectAuthority
	case DirectHostStopped:
		c.fixed(&r.Challenge, 32)
		c.u8(&r.Flags)
		c.u16(&r.Settled)
		c.fixed(&r.Signature, 64)
		return r.Role == DirectHost
	case DirectViewerStopped:
		c.fixed(&r.Challenge, 32)
		c.u8(&r.Flags)
		c.u16(&r.Settled)
		c.fixed(&r.Signature, 64)
		return r.Role == DirectViewer
	case DirectEnded:
		c.fixed(&r.Challenge, 32)
		c.u64(&r.Ended)
		c.u8(&r.Reason)
		c.tail(&r.Evidence, 298, 64)
		c.fixed(&r.Signature, 64)
		return r.Role == DirectAuthority
	}
	return false
}

func directNonzero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return true
		}
	}
	return false
}
func directSeq(b []byte) uint64 { return binary.BigEndian.Uint64(b) }
func directFrame(b []byte, optional bool) bool {
	return len(b) == 24 && (optional && !directNonzero(b) || directSeq(b) > 0 && directSeq(b) <= directMaxNumber && directNonzero(b[8:]))
}
func directEarlier(echo, frame []byte) bool {
	return directFrame(echo, true) && directSeq(echo) < directSeq(frame)
}
func directGeometry(w, h uint32) bool {
	return w > 0 && h > 0 && w <= 16384 && h <= 16384 && w*h <= 16777216
}
func (r *DirectRecord) inner(b []byte, op byte) bool {
	if len(b) < 13 || string(b[:4]) != "FC02" || b[4] != op || binary.BigEndian.Uint32(b[5:]) != r.Generation || binary.BigEndian.Uint32(b[9:]) != r.Mapping {
		return false
	}
	switch op {
	case 2:
		return len(b) == 24 && b[13] <= 3 && (b[14] == 1 || b[13] < 2 && b[14] == 2) && b[23] <= 1 && (b[13] != 3 || b[23] == 0) && directGeometry(binary.BigEndian.Uint32(b[15:]), binary.BigEndian.Uint32(b[19:]))
	case 3:
		return len(b) > 37 && directFrame(b[13:37], false)
	case 7:
		if r.Pause != 0 || len(b) < 63 || !directFrame(b[13:37], false) ||
			!directFrame(b[37:61], false) || !bytes.Equal(r.Echo, b[37:61]) {
			return false
		}
		count := int(binary.BigEndian.Uint16(b[61:]))
		b = b[63:]
		last := -1
		for i := 0; i < count; i++ {
			if len(b) < 7 || b[2] < 1 || b[2] > 2 {
				return false
			}
			idx, n := int(binary.BigEndian.Uint16(b)), binary.BigEndian.Uint32(b[3:])
			if idx <= last || idx >= 272 || n == 0 || uint64(n) > uint64(len(b)-7) {
				return false
			}
			last, b = idx, b[7+int(n):]
		}
		return count > 0 && len(b) == 0
	case 4:
		return len(b) == 37 && directFrame(b[13:], false)
	}
	return false
}
func directSignal(b []byte, sdp bool) bool {
	prefix := "candidate:"
	if sdp {
		prefix = "v=0\r\n"
	}
	if len(b) <= len(prefix) || !bytes.HasPrefix(b, []byte(prefix)) {
		return false
	}
	line := 0
	for i := 0; i < len(b); i++ {
		if sdp && b[i] == '\r' {
			i++
			if line == 0 || i == len(b) || b[i] != '\n' {
				return false
			}
			line = 0
		} else {
			line++
			if b[i] < 32 || b[i] > 126 || line > 1024 {
				return false
			}
		}
	}
	return !sdp || line == 0
}
func (r DirectRecord) signed() bool {
	return r.Op == DirectProbe || r.Op == DirectEchoProbe || r.Op == DirectClear || r.Op >= DirectHint && r.Op <= DirectEnded
}

func (r DirectRecord) valid(signing bool) bool {
	if !directNonzero(r.Digest) || !signing && r.signed() && !directNonzero(r.Signature) {
		return false
	}
	if r.Op == DirectHello || r.Op >= DirectHint {
		if r.Epoch|r.Generation|r.Mapping != 0 {
			return false
		}
	} else if r.Epoch == 0 || r.Generation == 0 || r.Mapping == 0 {
		return false
	}
	route := r.Route == DirectWSS || r.Route == DirectRTC
	switch r.Op {
	case DirectHello:
		return (r.Features == 7 || r.Features == 15) && r.Chunk == 900 && r.Lifetime == 150 && r.Turn == 0
	case DirectOpen:
		return route && r.First > 0 && r.inner(r.Screen, 2) && (r.Route == DirectWSS || r.Screen[13] == 2)
	case DirectOffer, DirectAnswer:
		return (r.Op == DirectOffer || directNonzero(r.OfferHash)) && directNonzero(r.Fingerprint) && directSignal(r.Sdp, true)
	case DirectCandidate:
		return directSignal(r.Candidate, false)
	case DirectGathered, DirectReady, DirectNeedWhole, DirectHint:
		return true
	case DirectProbe, DirectEchoProbe:
		return directNonzero(r.Token)
	case DirectAbandon:
		return r.Reason >= 1 && r.Reason <= 5
	case DirectBarrier, DirectClear:
		return route && r.NextEpoch > r.Epoch && directFrame(r.Highest, true)
	case DirectCopyFrom:
		return r.Index > 0 && r.Index < directMaxNumber
	case DirectLeaseSeen:
		return r.Lease > 0
	case DirectVisibility:
		return r.Flags <= 1
	case DirectPauseRequest:
		return r.Request > 0
	case DirectPause:
		return r.Pause > 0
	case DirectResume:
		return r.Pause > 0 && directFrame(r.Frame, false) && directFrame(r.Echo, false) && directEarlier(r.Echo, r.Frame)
	case DirectInputRefused:
		return r.Request > 0
	case DirectWssFrame:
		return (r.inner(r.Picture, 3) || r.inner(r.Picture, 7)) && directEarlier(r.Echo, r.Picture[13:37])
	case DirectAck:
		return r.Lease > 0 && (r.Recovery == 0 || r.Recovery == 1 && r.Pause != 0) && string(r.Proof[:4]) == "FVI2" && !directNonzero(r.Proof[4:8]) && r.inner(r.Proof[8:45], 4) && directNonzero(r.Proof[45:])
	case DirectPiece:
		return r.Lease > 0 && directFrame(r.Frame, false) && directGeometry(uint32(r.Width), uint32(r.Height)) &&
			r.Codec == 1 && r.Config == 1 && r.Flags == 1 && !directNonzero(r.Base) &&
			r.Total > 37 && r.Total <= 245760 && uint32(r.Count) == (r.Total+899)/900 && r.Part < r.Count &&
			directNonzero(r.WholeHash) && directEarlier(r.Echo, r.Frame) && len(r.Sealed) == 16+min(900, int(r.Total)-900*int(r.Part))
	case DirectStop:
		return directNonzero(r.Challenge) && r.Started > 0 && r.Deadline > r.Started && r.Deadline-r.Started <= 3000
	case DirectHostStopped, DirectViewerStopped:
		return directNonzero(r.Challenge) && r.Flags == 7 && r.Settled < 2500
	case DirectEnded:
		if r.Ended == 0 || r.Reason < 1 || r.Reason > 7 || !directNonzero(r.Challenge) {
			return false
		}
		if r.Reason != 1 {
			return len(r.Evidence) == 0
		}
		return directReceipts(r.Digest, r.Challenge, r.Evidence)
	}
	return false
}

func directReceipts(digest, challenge, pair []byte) bool {
	if len(pair) != 2*DirectReceiptBytes {
		return false
	}
	h, eh := DecodeDirect(pair[:DirectReceiptBytes], DirectHost)
	v, ev := DecodeDirect(pair[DirectReceiptBytes:], DirectViewer)
	return eh == nil && ev == nil && h.Op == DirectHostStopped && v.Op == DirectViewerStopped &&
		bytes.Equal(digest, h.Digest) && bytes.Equal(digest, v.Digest) && bytes.Equal(challenge, h.Challenge) && bytes.Equal(challenge, v.Challenge)
}

func DecodeDirect(wire []byte, from DirectRole) (DirectRecord, error) {
	if len(wire) < DirectHeaderBytes || len(wire) > 245724 || string(wire[:4]) != "FC03" || wire[5] != byte(from) {
		return DirectRecord{}, errDirect
	}
	r := DirectRecord{Op: DirectOp(wire[4]), Role: from}
	c := directCodec{read: true, b: wire[6:]}
	if !r.layout(&c) || c.failed || len(c.b) != 0 || !r.valid(false) {
		return DirectRecord{}, errDirect
	}
	return r, nil
}
func (r DirectRecord) encode(signing bool) ([]byte, error) {
	if signing {
		if !r.signed() {
			return nil, errDirect
		}
		r.Signature = make([]byte, 64)
	}
	c := directCodec{b: []byte{'F', 'C', '0', '3', byte(r.Op), byte(r.Role)}}
	if !r.layout(&c) || c.failed || !r.valid(signing) {
		return nil, errDirect
	}
	if signing {
		return c.b[:len(c.b)-64], nil
	}
	return c.b, nil
}
func (r DirectRecord) Encode() ([]byte, error)       { return r.encode(false) }
func (r DirectRecord) SigningBytes() ([]byte, error) { return r.encode(true) }

// PieceContext returns the exact AAD and nonce before sealing. Seal once per tuple.
func (r DirectRecord) PieceContext() (aad, nonce []byte, err error) {
	if r.Op != DirectPiece || r.Total > 245760 || uint32(r.Part)*900 >= r.Total {
		return nil, nil, errDirect
	}
	r.Sealed = make([]byte, 16+min(900, int(r.Total)-900*int(r.Part)))
	wire, err := r.Encode()
	if err != nil {
		return nil, nil, err
	}
	nonce = binary.BigEndian.AppendUint32([]byte("FC03-PIECE"), r.Epoch)
	nonce = append(nonce, r.Frame[:8]...)
	nonce = binary.BigEndian.AppendUint16(nonce, r.Part)
	return wire[:DirectPieceHeaderBytes], nonce, nil
}

// For endpoint interoperability tests only. The relay never receives the KX keys.
func DeriveDirectKey(directionKey, digest []byte, sender DirectRole, purpose byte) ([]byte, error) {
	if len(digest) != 32 || len(directionKey) != 32 || !directNonzero(digest) || !directNonzero(directionKey) ||
		(sender != DirectViewer && sender != DirectHost) || (purpose != 1 && !(purpose == 2 && sender == DirectHost)) {
		return nil, errDirect
	}
	return hkdf.Key(sha256.New, directionKey, digest, string([]byte{'F', 'C', '0', '3', byte(sender), purpose}), 32)
}

type DirectVerify func(role DirectRole, text, signature []byte) bool

type DirectLane byte

const (
	DirectMediaLane DirectLane = iota + 1
	DirectProbeLane
	DirectPictureLane
	DirectControlLane
)

func (r DirectRecord) Lane() DirectLane {
	switch {
	case r.Op >= DirectStop && r.Op <= DirectEnded:
		return DirectControlLane
	case r.Op == DirectPiece:
		return DirectPictureLane
	case r.Op == DirectProbe || r.Op == DirectEchoProbe || r.Op == DirectHint:
		return DirectProbeLane
	default:
		return DirectMediaLane
	}
}

// Select active, proposed, retiring or session scope from trusted local state.
func DecodeDirectScoped(wire []byte, from DirectRole, lane DirectLane, digest []byte, epoch, generation, mapping uint32) (DirectRecord, error) {
	r, err := DecodeDirect(wire, from)
	if err != nil || r.Lane() != lane || !bytes.Equal(digest, r.Digest) || r.Epoch != epoch || r.Generation != generation || r.Mapping != mapping {
		return DirectRecord{}, errDirect
	}
	return r, nil
}

func DirectCleared(barrier, clear []byte, verify DirectVerify) bool {
	b, err := DecodeDirect(barrier, DirectHost)
	if err != nil || b.Op != DirectBarrier {
		return false
	}
	c, err := DecodeDirectScoped(clear, DirectViewer, DirectMediaLane, b.Digest, b.Epoch, b.Generation, b.Mapping)
	return err == nil && c.Op == DirectClear && c.NextEpoch == b.NextEpoch && c.Route == b.Route && bytes.Equal(c.Highest, b.Highest) && directVerified(clear, DirectViewer, verify)
}

type DirectStopCheck struct {
	NowMS, ElapsedMS uint64 // wall and monotonic elapsed since the FIRST local Stop
	Clean            bool   // prior switch debts paid, clocks sound, no contradiction
}

func directVerified(wire []byte, role DirectRole, verify DirectVerify) bool {
	return verify != nil && len(wire) >= 64 && verify(role, wire[:len(wire)-64], wire[len(wire)-64:])
}

const directClockSkewMS = 2000

// DirectStopEvidence is the relay's decision immediately before signing.
// Evidence is always in host/viewer order, independent of arrival order.
// Keep a failed/expired decision terminal in the session owner.
func DirectStopEvidence(digest, stop, host, viewer []byte, clock DirectStopCheck, verify DirectVerify) ([]byte, bool) {
	if !clock.Clean || clock.ElapsedMS >= 3000 || len(host) != DirectReceiptBytes || len(viewer) != DirectReceiptBytes {
		return nil, false
	}
	s, err := DecodeDirect(stop, DirectAuthority)
	if err != nil || s.Op != DirectStop || !bytes.Equal(digest, s.Digest) || clock.NowMS >= s.Deadline || s.Started > clock.NowMS+directClockSkewMS {
		return nil, false
	}
	pair := append(bytes.Clone(host), viewer...)
	if !directReceipts(digest, s.Challenge, pair) || !directVerified(stop, DirectAuthority, verify) ||
		!directVerified(host, DirectHost, verify) || !directVerified(viewer, DirectViewer, verify) {
		return nil, false
	}
	return pair, true
}

// DirectConfirmed verifies the signed verdict and BOTH original receipts.
func DirectConfirmed(digest, stop, ended []byte, clock DirectStopCheck, verify DirectVerify) bool {
	e, err := DecodeDirect(ended, DirectAuthority)
	if err != nil || e.Op != DirectEnded || e.Reason != 1 || e.Ended > clock.NowMS+directClockSkewMS || !directVerified(ended, DirectAuthority, verify) {
		return false
	}
	s, err := DecodeDirect(stop, DirectAuthority)
	if err != nil || s.Op != DirectStop || e.Ended < s.Started || e.Ended >= s.Deadline {
		return false
	}
	_, ok := DirectStopEvidence(digest, stop, e.Evidence[:DirectReceiptBytes], e.Evidence[DirectReceiptBytes:], clock, verify)
	return ok
}
