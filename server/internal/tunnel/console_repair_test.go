package tunnel

import (
	"encoding/binary"
	"os"
	"testing"
	"time"
)

// Counterfactual only. The live FC03 contract fixes 150 ms and excludes
// repair. Model one equal-sized parity part as the ability to lose any
// one distinct piece. This is an upper bound, with no negotiated wire format,
// CPU, DTLS, scheduling, retransmission or decoder cost.
func TestLineRepairSensitivity(t *testing.T) {
	path := os.Getenv("FRONTERA_REPAIR_PLAN")
	if path == "" {
		t.Skip("requires an offline datagram plan")
	}
	for _, variant := range []struct {
		ttl, pieces, extra int
	}{{150, 8, 0}, {100, 8, 0}, {250, 8, 0}, {150, 8, 1}, {150, 7, 0}, {150, 7, 1}} {
		r := readLineRun(t, path)
		r.start = time.Unix(1, 0)
		line, err := newDatagramLine(r, datagramFaults{})
		if err != nil {
			t.Fatal(err)
		}
		// Reducing payload by one full part pays for parity inside 8 KiB.
		pieces := variant.pieces
		var latest, complete, submitted, frozen, freshUntil int
		have := make(map[int]int)
		drain := func(at time.Time) {
			for _, p := range line.drain(at) {
				id := int(binary.BigEndian.Uint32(p.Data))
				have[id]++
				if have[id] != pieces || id <= latest {
					continue
				}
				latest = id
				complete++
				arrival := int(p.At.Sub(r.start).Milliseconds())
				frozen += max(0, arrival-freshUntil)
				freshUntil = (id-1)*100 + 350
			}
		}
		for ms := 0; ms < int(r.Duration); ms += 100 {
			at := r.start.Add(time.Duration(ms) * time.Millisecond)
			drain(at)
			for dir := range 2 {
				r.due(at, 256, dir)
			}
			submitted++
			for part := range pieces + variant.extra {
				size := 1098
				if part == pieces-1 {
					size = 308 + 198
				}
				data := make([]byte, size)
				binary.BigEndian.PutUint32(data, uint32(submitted))
				if err := line.send(at, 0, data, time.Duration(variant.ttl)*time.Millisecond); err != nil {
					t.Fatal(err)
				}
			}
		}
		drain(r.start.Add(time.Duration(r.Duration) * time.Millisecond))
		frozen += max(0, int(r.Duration)-freshUntil)
		// Charge in-flight bytes without crediting a post-window paint.
		line.drain(r.start.Add(time.Duration(r.Duration+int64(variant.ttl)) * time.Millisecond))
		c := line.counts[0]
		if c.Overflow != 0 || c.Submitted != c.Delivered+c.Dropped+c.Expired {
			t.Fatal(c)
		}
		t.Logf("ttl=%d pieces=%d parity=%d complete=%d/%d bytes=%d moving_gap_ms=%d",
			variant.ttl, pieces, variant.extra, complete, submitted, c.WireBytes, frozen)
	}
}
