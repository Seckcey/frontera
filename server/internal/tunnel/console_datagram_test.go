package tunnel

// Deterministic virtual time, no sockets or sleeps. One driver supplies packets in
// send order and drains at the chosen instants. Payloads are opaque wire bytes.
import (
	"bytes"
	"container/heap"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/rand/v2"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

var errLinePlan = errors.New("invalid datagram plan or event")

type datagramFaults struct {
	Duplicate, Reorder float64       // probabilities per original and per transmitted copy
	Hold               time.Duration // extra propagation when selected for reordering
}

type linePacket struct {
	At        time.Time
	Direction int
	Data      []byte
	Order     uint64
}
type linePackets []linePacket

func (q linePackets) Len() int { return len(q) }
func (q linePackets) Less(i, j int) bool {
	if q[i].At.Equal(q[j].At) {
		return q[i].Order < q[j].Order
	}
	return q[i].At.Before(q[j].At)
}
func (q linePackets) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *linePackets) Push(v any)   { *q = append(*q, v.(linePacket)) }
func (q *linePackets) Pop() any {
	n := len(*q) - 1
	p := (*q)[n]
	(*q)[n] = linePacket{}
	*q = (*q)[:n]
	return p
}

type packetCounts struct {
	Submitted, Copies, WireBytes, Dropped, Held, Expired, Overflow, Delivered uint64
}
type datagramLine struct {
	run     *lineRun
	faults  datagramFaults
	rng     [2]*rand.Rand
	counts  [2]packetCounts
	waiting linePackets
	order   uint64
	last    time.Time
}

func probability(p float64) bool { return !math.IsNaN(p) && p >= 0 && p <= 1 }

// Use a datagram plan, never an ordered plan that lost the original slot delay,
// and never reapply software shaping on top of netem.
func newDatagramLine(r *lineRun, f datagramFaults) (*datagramLine, error) {
	if r.Mode != "datagram" || r.Duration < 1 || r.Duration > 600000 || len(r.Slots) == 0 || r.Slots[0].At != 0 ||
		!probability(f.Duplicate) || !probability(f.Reorder) || f.Hold < 0 || f.Hold > time.Minute || f.Reorder > 0 && f.Hold == 0 {
		return nil, errLinePlan
	}
	d := &datagramLine{run: r, faults: f}
	for dir, rate := range r.Kbps {
		if rate <= 0 || rate > 1000000 {
			return nil, errLinePlan
		}
		d.rng[dir] = rand.New(rand.NewPCG(uint64(r.Seed), uint64(dir+1)))
	}
	for i, s := range r.Slots {
		if len(s.UDPDelay) != 2 || len(s.Loss) != 2 || s.At >= r.Duration || i > 0 && s.At <= r.Slots[i-1].At {
			return nil, errLinePlan
		}
		for dir, delay := range s.UDPDelay {
			if delay < 0 || delay > 60000 || !probability(s.Loss[dir]) {
				return nil, errLinePlan
			}
		}
	}
	return d, nil
}

// Invalid calls change nothing. A copy dropped on the link still costs its full
// size. A packet already expired in the sender queue never reaches the link.
func (d *datagramLine) send(at time.Time, dir int, wire []byte, ttl time.Duration) error {
	r := d.run
	r.mu.Lock()
	defer r.mu.Unlock()
	if dir < 0 || dir > 1 || len(wire) == 0 || len(wire) > 65507 || ttl <= 0 || at.Before(d.last) || r.start.IsZero() || at.Before(r.start) ||
		at.Sub(r.start) >= time.Duration(r.Duration)*time.Millisecond {
		return errLinePlan
	}
	d.last = at
	end := at.Add(ttl)
	rng, c := d.rng[dir], &d.counts[dir]
	c.Submitted++
	copies := 1
	if rng.Float64() < d.faults.Duplicate {
		copies++
		c.Copies++
	}
	for i := 0; i < copies; i++ {
		// Reserve only if transmission can start before expiry. The lifetime also
		// applies after serialization and propagation, including a reordered copy.
		if !r.free[dir].Before(end) || r.free[dir].Sub(r.start).Milliseconds() >= r.Duration {
			c.Expired++
			continue
		}
		start := r.reserveLocked(at, len(wire), dir)
		c.WireBytes += uint64(len(wire))
		ms := start.Sub(r.start).Milliseconds()
		s := r.Slots[sort.Search(len(r.Slots), func(i int) bool { return r.Slots[i].At > ms })-1]
		if rng.Float64() < s.Loss[dir] {
			c.Dropped++
			continue
		}
		due := r.free[dir].Add(time.Duration(s.UDPDelay[dir]) * time.Millisecond)
		if rng.Float64() < d.faults.Reorder {
			due = due.Add(d.faults.Hold)
			c.Held++
		}
		if !due.Before(end) {
			c.Expired++
			continue
		}
		if len(d.waiting) >= 4096 {
			c.Overflow++
			continue
		}
		d.order++
		heap.Push(&d.waiting, linePacket{due, dir, bytes.Clone(wire), d.order})
	}
	return nil
}

// A drain advances the virtual clock through all due events. Use packet.At for
// delivery, even if the test drains several slots in one call.
func (d *datagramLine) drain(until time.Time) []linePacket {
	d.run.mu.Lock()
	defer d.run.mu.Unlock()
	if until.Before(d.last) {
		panic("datagram clock reversed")
	}
	d.last = until
	var out []linePacket
	for len(d.waiting) > 0 && !d.waiting[0].At.After(until) {
		p := heap.Pop(&d.waiting).(linePacket)
		d.counts[p.Direction].Delivered++
		out = append(out, p)
	}
	return out
}

func packetPlan(t *testing.T) *lineRun {
	t.Helper()
	var r lineRun
	if err := json.Unmarshal([]byte(`{"seed":61,"mode":"datagram","duration":1000,"kbps":[1000,1000],"slots":[
 {"at":0,"loss":[0,1],"delay":[8,12],"retry":[500,250],"udpDelay":[50,1]},
 {"at":10,"loss":[0,0],"delay":[3,7],"retry":[0,0],"udpDelay":[3,7]}]}`), &r); err != nil {
		t.Fatal(err)
	}
	r.start = time.Unix(1, 0)
	return &r
}

func TestDatagramLine(t *testing.T) {
	r := packetPlan(t)
	d, err := newDatagramLine(r, datagramFaults{})
	if err != nil {
		t.Fatal(err)
	}
	ms := time.Millisecond
	at := func(x time.Duration) time.Time { return r.start.Add(x * ms) }
	send := func(x time.Duration, dir int, tag byte, ttl time.Duration) {
		wire := bytes.Repeat([]byte{tag}, 125) // 1 ms
		if err := d.send(at(x), dir, wire, ttl*ms); err != nil {
			t.Fatal(err)
		}
		clear(wire)
	}
	send(0, 0, 1, 150)
	send(0, 1, 2, 150) // lost, charged
	// TCP consumes the next 9 ms on each direction. Its retry never stalls UDP.
	if due := r.due(at(0), 1125, 0); due != at(518) {
		t.Fatal(due)
	}
	if due := r.due(at(0), 1125, 1); due != at(272) {
		t.Fatal(due)
	}
	send(1, 0, 3, 9)   // expires before serialization at 10
	send(1, 0, 4, 150) // later send delivered first
	send(1, 1, 5, 150)
	send(2, 0, 6, 13) // arrival at 15, exactly expired
	if got := d.drain(at(13)); len(got) != 0 {
		t.Fatal("early")
	}
	got := d.drain(at(60))
	if len(got) != 3 {
		t.Fatal(got)
	}
	for i, want := range []struct {
		at  time.Duration
		tag byte
		dir int
	}{{14, 4, 0}, {18, 5, 1}, {51, 1, 0}} {
		if got[i].At != at(want.at) || got[i].Data[0] != want.tag || got[i].Direction != want.dir {
			t.Fatal(i, got[i])
		}
	}
	if d.counts[0].WireBytes != 375 || d.counts[0].Expired != 2 || d.counts[1].Dropped != 1 || d.counts[1].WireBytes != 250 {
		t.Fatal(d.counts)
	}
}

func TestDatagramCopies(t *testing.T) {
	r := packetPlan(t)
	d, err := newDatagramLine(r, datagramFaults{1, 1, 2 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	start := r.start.Add(20 * time.Millisecond)
	if err := d.send(start, 0, make([]byte, 125), time.Second); err != nil {
		t.Fatal(err)
	}
	if due := r.due(start, 125, 0); due != start.Add(6*time.Millisecond) {
		t.Fatal("copies did not consume TCP capacity", due)
	}
	got := d.drain(start.Add(time.Second))
	if len(got) != 2 || got[0].At != start.Add(6*time.Millisecond) || got[1].At != start.Add(7*time.Millisecond) ||
		d.counts[0].Copies != 1 || d.counts[0].Held != 2 || !bytes.Equal(got[0].Data, got[1].Data) {
		t.Fatal(d.counts)
	}
}

func TestDatagramReplay(t *testing.T) {
	run := func(seed int64) []linePacket {
		r := packetPlan(t)
		r.Seed = seed
		r.Slots[1].Loss = []float64{.25, .125}
		d, err := newDatagramLine(r, datagramFaults{.2, .4, 10 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 200; i++ {
			if err := d.send(r.start.Add(time.Duration(i)*time.Millisecond), i%2, []byte{byte(i)}, 150*time.Millisecond); err != nil {
				t.Fatal(err)
			}
		}
		out := d.drain(r.start.Add(time.Second))
		if len(out) == 0 {
			t.Fatal("empty replay")
		}
		for i := 1; i < len(out); i++ {
			if out[i].At.Before(out[i-1].At) || out[i].At == out[i-1].At && out[i].Order <= out[i-1].Order {
				t.Fatal("unstable order")
			}
		}
		return out
	}
	a := run(61)
	if !reflect.DeepEqual(a, run(61)) || reflect.DeepEqual(a, run(62)) {
		t.Fatal("seed did not control replay")
	}
	r := packetPlan(t)
	r.Slots[1].UDPDelay = nil
	if _, err := newDatagramLine(r, datagramFaults{}); err == nil {
		t.Fatal("accepted missing propagation delay")
	}
}

// Feed a real line_plan.py --mode datagram file to an entirely virtual run.
// The fingerprint covers actual direction, arrival time and original send ID.
func TestDatagramPlanReplay(t *testing.T) {
	path := os.Getenv("FRONTERA_DATAGRAM_PLAN")
	if path == "" {
		t.Skip("optional offline datagram plan")
	}
	replay := func() ([2]packetCounts, string) {
		r := readLineRun(t, path)
		r.start = time.Unix(1, 0)
		d, err := newDatagramLine(r, datagramFaults{.02, .05, 35 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.New()
		drain := func(at time.Time) {
			for _, p := range d.drain(at) {
				hash.Write(binary.BigEndian.AppendUint64(nil, uint64(p.At.Sub(r.start))))
				hash.Write([]byte{byte(p.Direction)})
				hash.Write(p.Data[:8])
			}
		}
		for ms := int64(0); ms < r.Duration; ms += 10 {
			at := r.start.Add(time.Duration(ms) * time.Millisecond)
			drain(at)
			for dir, n := range []int{1098, 208} {
				if ms%100 == 0 {
					r.due(at, 256, dir)
				} // ordered bytes using the same clock
				wire := make([]byte, n)
				binary.BigEndian.PutUint64(wire, uint64(ms))
				if err := d.send(at, dir, wire, 150*time.Millisecond); err != nil {
					t.Fatal(err)
				}
			}
		}
		drain(r.start.Add(time.Duration(r.Duration+150) * time.Millisecond))
		for _, c := range d.counts {
			if c.Overflow != 0 || c.Submitted+c.Copies != c.Delivered+c.Dropped+c.Expired {
				t.Fatal("lost accounting", c)
			}
		}
		return d.counts, string(hash.Sum(nil))
	}
	counts, digest := replay()
	if next, again := replay(); next != counts || again != digest {
		t.Fatal("replay mismatch")
	}
	t.Logf("delivery %x counts %+v", digest, counts)
}

// Play the frozen opaque bytes, not a regenerated packet of nominal size.
// Interleave mandatory traffic on exactly the same serialization ledger.
func TestDatagramFrozenPair(t *testing.T) {
	data, err := os.ReadFile("../../../native/direct_vectors.txt")
	if err != nil {
		t.Fatal(err)
	}
	wires := map[string][]byte{}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 4 || (f[0] != "ok" && f[0] != "signed") {
			continue
		}
		wire, err := hex.DecodeString(f[3])
		if err != nil {
			t.Fatal(err)
		}
		wires[f[1]] = wire
	}
	type runResult struct {
		counts  [2]packetCounts
		packets []linePacket
		ordered [2]time.Time
	}
	play := func(seed int64) runResult {
		r := packetPlan(t)
		r.Seed = seed
		r.Slots[1].Loss = []float64{.18, .10}
		line, err := newDatagramLine(r, datagramFaults{.3, .4, 40 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		var output runResult
		for i := 0; i < 100; i++ {
			at := r.start.Add(time.Duration(i) * 9 * time.Millisecond)
			output.packets = append(output.packets, line.drain(at)...)
			for dir, labels := range [][]string{{"full_piece", "piece", "last_byte", "boundary"}, {"probe", "hint"}} {
				if i%4 == 0 {
					output.ordered[dir] = r.due(at, len(wires[[]string{"wss", "ack"}[dir]]), dir)
				}
				ttl := 150 * time.Millisecond
				if i%9 == 0 {
					ttl = 3 * time.Millisecond
				}
				if err := line.send(at, dir, wires[labels[i%len(labels)]], ttl); err != nil {
					t.Fatal(err)
				}
			}
		}
		output.packets = append(output.packets, line.drain(r.start.Add(2*time.Second))...)
		output.counts = line.counts
		for _, c := range output.counts {
			if c.Submitted != 100 || c.Copies*c.Held*c.Expired*c.Dropped*c.Delivered == 0 || c.Overflow != 0 || c.Submitted+c.Copies != c.Delivered+c.Dropped+c.Expired {
				t.Fatal(c)
			}
		}
		reordered := false
		for i, p := range output.packets {
			if i > 0 && output.packets[i-1].Order > p.Order {
				reordered = true
			}
			if _, e := DecodeDirect(p.Data, []DirectRole{DirectHost, DirectViewer}[p.Direction]); e != nil {
				t.Fatal("wire changed in flight")
			}
		}
		if !reordered {
			t.Fatal("did not exercise reordering")
		}
		return output
	}
	a := play(61)
	if !reflect.DeepEqual(a, play(61)) || reflect.DeepEqual(a, play(62)) {
		t.Fatal("unpaired replay")
	}
	t.Logf("frozen packets down/up %+v", a.counts)
}

// Virtual time only. A picture counts just once, after every distinct piece
// arrives and only if a newer complete picture has not overtaken it.
func TestCompletePictureReplay(t *testing.T) {
	path := os.Getenv("FRONTERA_PICTURE_PLAN")
	if path == "" {
		t.Skip("set FRONTERA_PICTURE_PLAN to a private datagram plan")
	}
	for _, size := range []int{40960, 33436, 13414, 6608} {
		r := readLineRun(t, path)
		r.start = time.Unix(1, 0)
		line, err := newDatagramLine(r, datagramFaults{})
		if err != nil {
			t.Fatal(err)
		}
		pieces := (size + 899) / 900
		counts := make([]int, (r.Duration+99)/100)
		var painted, submitted, latest int
		var longest time.Duration
		last := r.start
		take := func(at time.Time) {
			for _, p := range line.drain(at) {
				id := int(binary.BigEndian.Uint32(p.Data))
				counts[id-1]++
				if counts[id-1] == pieces && id > latest {
					painted++
					latest = id
					longest = max(longest, p.At.Sub(last))
					last = p.At
				}
			}
		}
		for ms := int64(0); ms+150 < r.Duration; ms += 100 {
			at := r.start.Add(time.Duration(ms) * time.Millisecond)
			take(at)
			for dir := 0; dir < 2; dir++ {
				r.due(at, 256, dir)
			}
			submitted++
			for off := 0; off < size; off += 900 {
				packet := make([]byte, min(900, size-off)+198)
				binary.BigEndian.PutUint32(packet, uint32(submitted))
				if err := line.send(at, 0, packet, 150*time.Millisecond); err != nil {
					t.Fatal(err)
				}
			}
		}
		finish := r.start.Add(time.Duration(r.Duration) * time.Millisecond)
		take(finish)
		longest = max(longest, finish.Sub(last))
		c := line.counts[0]
		if c.Overflow != 0 || c.Submitted != c.Expired+c.Delivered+c.Dropped || c.Copies != 0 || c.Submitted != uint64(submitted*pieces) || painted == 0 {
			t.Fatal(c)
		}
		t.Logf("payload=%d wire=%d completed=%d/%d longest_gap_ms=%d", size, size+198*pieces, painted, submitted, longest.Milliseconds())
	}
}
