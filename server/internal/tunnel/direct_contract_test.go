package tunnel

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestDirectVectors(t *testing.T) {
	src, err := os.ReadFile("../../../native/direct_vectors.txt")
	if err != nil {
		t.Fatal(err)
	}
	digest := bytes.Repeat([]byte{0x31}, 32)
	kx := bytes.Repeat([]byte{0x42}, 32)
	keys := make(map[DirectRole]ed25519.PublicKey)
	wires := make(map[string][]byte)
	ops := make(map[DirectOp]bool)
	rejects, verdicts, nonces := 0, 0, 0
	verify := func(role DirectRole, text, sig []byte) bool {
		return len(keys[role]) == 32 && ed25519.Verify(keys[role], text, sig)
	}
	number := func(text string) uint64 {
		n, e := strconv.ParseUint(text, 10, 64)
		if e != nil {
			t.Fatal(e)
		}
		return n
	}
	for _, line := range strings.Split(string(src), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] == "#" {
			continue
		}
		if len(f) != 4 && !(len(f) == 8 && f[0] == "verdict") {
			t.Fatal("invalid vector line")
		}
		kind, name := f[0], f[1]
		if kind == "verdict" {
			c := DirectStopCheck{NowMS: number(f[4]), ElapsedMS: number(f[3]), Clean: f[5] == "1"}
			if got := DirectConfirmed(digest, wires[f[6]], wires[f[7]], c, verify); got != (f[2] == "1") {
				t.Fatal(name, got)
			}
			verdicts++
			continue
		}
		role := DirectRole(number(f[2]))
		b, e := hex.DecodeString(f[3])
		if e != nil {
			t.Fatal(name, e)
		}
		switch kind {
		case "pub":
			keys[role] = b
		case "kdf1", "kdf2":
			k, e := DeriveDirectKey(kx, digest, role, kind[3]-'0')
			if e != nil || !bytes.Equal(k, b) {
				t.Fatal(name, e)
			}
		case "nonce":
			wire := wires[name]
			r, e := DecodeDirect(wire, role)
			if e != nil {
				t.Fatal(name, e)
			}
			aad, nonce, e := r.PieceContext()
			if e != nil || !bytes.Equal(aad, wire[:182]) || !bytes.Equal(nonce, b) {
				t.Fatal(name, e)
			}
			nonces++
		case "bad":
			if _, e := DecodeDirect(b, role); e == nil {
				t.Fatal("accepted", name)
			}
			rejects++
		case "ok", "signed":
			r, e := DecodeDirect(b, role)
			if e != nil {
				t.Fatal(name, e)
			}
			wire, e := r.Encode()
			if e != nil || !bytes.Equal(wire, b) {
				t.Fatal(name, "round trip", e)
			}
			if kind == "signed" {
				text, e := r.SigningBytes()
				if e != nil || !bytes.Equal(text, b[:len(b)-64]) || !verify(role, text, r.Signature) {
					t.Fatal(name, "signature")
				}
			}
			if r.Op == DirectAck {
				text := append([]byte("frontera-console-viewer-v2"), digest...)
				if !verify(DirectViewer, append(text, r.Proof[:45]...), r.Proof[45:]) {
					t.Fatal(name, "FVI2")
				}
			}
			for i := 0; i < len(b); i++ {
				// Only variable text or image tails can have valid strict prefixes.
				if r.Op == DirectWssFrame || r.Op == DirectCandidate || r.Op == DirectOffer || r.Op == DirectAnswer {
					break
				}
				if _, e := DecodeDirect(b[:i], role); e == nil {
					t.Fatalf("%s accepted %d-byte truncation", name, i)
				}
			}
			wires[name] = wire
			ops[r.Op] = true
			r.Digest = nil
			if _, e = r.Encode(); e == nil {
				t.Fatal(name, "invalid encode")
			}
		default:
			t.Fatal(kind)
		}
	}
	if len(ops) != 28 || rejects < 108 || verdicts < 16 || nonces < 4 {
		t.Fatal("incomplete coverage")
	}
	barrier, clearWire := wires["barrier"], wires["clear"]
	if !DirectCleared(barrier, clearWire, verify) || DirectCleared(wires["empty_barrier"], clearWire, verify) {
		t.Fatal("clear debt")
	}
	for _, i := range []int{6, 38, 42, 46, 53, 78} {
		other := bytes.Clone(barrier)
		other[i] ^= 1
		if DirectCleared(other, clearWire, verify) {
			t.Fatal("different barrier", i)
		}
	}
	if _, err := DecodeDirectScoped(clearWire, DirectViewer, DirectControlLane, digest, 5, 7, 9); err == nil {
		t.Fatal("wrong lane")
	}
	if _, err := DeriveDirectKey(kx, digest, DirectViewer, 2); err == nil {
		t.Fatal("reverse picture key")
	}
	// These are independent of relay arrival order. A single proof and an
	// unverified or cross-role pair can never yield evidence for confirmed end.
	c := DirectStopCheck{NowMS: 1100, ElapsedMS: 100, Clean: true}
	collect := func(h, v string, verify DirectVerify) bool {
		pair, ok := DirectStopEvidence(digest, wires["stop"], wires[h], wires[v], c, verify)
		if ok && !bytes.Equal(pair, wires["end"][91:389]) {
			t.Fatal("wrong signed evidence")
		}
		return ok
	}
	if !collect("host", "viewer", verify) || collect("host", "", verify) || collect("", "viewer", verify) ||
		collect("viewer", "host", verify) || collect("host", "host", verify) || collect("host", "viewer", nil) {
		t.Fatal("relay confirmation")
	}
	t.Logf("%d round trips, %d rejections, %d verdicts, %d nonces", len(wires), rejects, verdicts, nonces)
}

// Malformed input must never panic or admit another spelling.
func FuzzDecodeDirect(f *testing.F) {
	f.Add([]byte("FC03"), byte(2))
	f.Fuzz(func(t *testing.T, b []byte, role byte) {
		r, err := DecodeDirect(b, DirectRole(role))
		if err != nil {
			return
		}
		out, err := r.Encode()
		if err != nil || !bytes.Equal(b, out) {
			t.Fatal("noncanonical record")
		}
	})
}
