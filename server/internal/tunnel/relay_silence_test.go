package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
)

// The real relay between two ends that behave like the real ones, in a time of its own. Each of the four lanes can fall silent,
// each way by itself. A silent lane takes nothing at all from the relay, not even into a buffer, and what its end sends meanwhile
// arrives at once when the silence is over.
type silentLine struct {
	mu      sync.Mutex
	up      time.Time // Silent towards the relay until then.
	down    time.Time // Silent from the relay until then.
	sent    chan []byte
	got     chan silentFrame
	closed  chan struct{}
	closing sync.Once
	binary  bool
	passed  atomic.Int64 // Frames that the relay has got rid of.
}

type silentFrame struct {
	typ  websocket.MessageType
	wire []byte
}

func newSilentLine(lane Lane) *silentLine {
	return &silentLine{sent: make(chan []byte, 4096), got: make(chan silentFrame, 8192), closed: make(chan struct{}), binary: lane == LaneMedia}
}

func (l *silentLine) quiet(up, down time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.up, l.down = time.Now().Add(up), time.Now().Add(down)
}

// pass waits until the silence in one direction is over.
func (l *silentLine) pass(ctx context.Context, until *time.Time) error {
	for {
		l.mu.Lock()
		left := time.Until(*until)
		l.mu.Unlock()
		if left <= 0 {
			return nil
		}
		timer := time.NewTimer(left)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-l.closed:
			timer.Stop()
			return net.ErrClosed
		}
	}
}

func (*silentLine) SetReadLimit(int64) {}

func (l *silentLine) Read(ctx context.Context) (websocket.MessageType, []byte, error) {
	select {
	case wire := <-l.sent:
		if err := l.pass(ctx, &l.up); err != nil {
			return 0, nil, err
		}
		if l.binary {
			return websocket.MessageBinary, wire, nil
		}
		return websocket.MessageText, wire, nil
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	case <-l.closed:
		return 0, nil, net.ErrClosed
	}
}

func (l *silentLine) Write(ctx context.Context, typ websocket.MessageType, wire []byte) error {
	if err := l.pass(ctx, &l.down); err != nil {
		_ = l.CloseNow() // As the real one: a write that was given up leaves nothing to go on with.
		return err
	}
	l.passed.Add(1)
	l.got <- silentFrame{typ, bytes.Clone(wire)}
	return nil
}

func (l *silentLine) CloseNow() error {
	l.closing.Do(func() { close(l.closed) })
	return nil
}

// silentEnd asks for leases as the viewer and the PC do: one question at a time, 260 ms after the one before at the earliest. It
// hands its own lease to the other end, and it stops when its own or the other's has run out.
type silentEnd struct {
	world          *silentWorld
	role           Role
	keys           testEndpoint
	control, media *silentLine

	ready        bool
	first        []byte // Its latest lease, for the moment when the relay lets media through.
	asked        map[uint64]time.Time
	seq          uint64
	leases       []Lease // Its own, in order.
	arrived      []time.Time
	pairs        map[string]bool
	ownUntil     time.Time
	otherUntil   time.Time
	received     [][]byte // Everything of the other end that is no lease.
	stop         *StopNotice
	ended        *EndedNotice
	lost         string
	confirmsStop bool
	wrongReceipt bool // It signs for a Stop that nobody has asked for.
	receipts     int  // How often it has confirmed the right one.
	stops, ends  int  // How often it was told each.
	copies       int  // Replies that came over the media lane first.
}

type silentWorld struct {
	t            *testing.T
	mu           sync.Mutex // The test holds it except while it waits. Both ends take it for each thing that they do.
	auth         *Authority
	relay        *Relay
	sess         *Session
	viewer, host *silentEnd
	digest       string
	began        time.Time
}

const silentLease = byte('L') // The first byte of a lease on its way to the other end. Everything else begins with another one.

func newSilentWorld(t *testing.T, payload Payload) *silentWorld {
	t.Helper()
	auth, err := NewAuthority()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	cfg := validConfig(now)
	cfg.Payload, cfg.HardExpiry, cfg.GrantExpiry = payload, now.Add(30*time.Minute), now.Add(45*time.Second)
	sess, err := auth.NewSession(cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	w := &silentWorld{t: t, auth: auth, relay: NewRelay(), sess: sess, began: time.Now()}
	w.mu.Lock()
	t.Cleanup(func() {
		w.mu.Unlock()
		_ = w.relay.Close()
		synctest.Wait()
	})
	if err := w.relay.Add(sess); err != nil {
		t.Fatal(err)
	}
	for _, role := range []Role{RoleViewer, RoleHost} {
		end := &silentEnd{world: w, role: role, keys: newTestEndpoint(t, 0), asked: map[uint64]time.Time{}, pairs: map[string]bool{}, confirmsStop: role == RoleHost,
			control: newSilentLine(LaneControl), media: newSilentLine(LaneMedia)}
		if end.keys.tickets, err = sess.Register(role, end.keys.kxPub[:], end.keys.signPub, now); err != nil {
			t.Fatal(err)
		}
		if role == RoleViewer {
			w.viewer = end
		} else {
			w.host = end
		}
	}
	w.digest, _ = sess.ManifestDigestString()
	for _, end := range []*silentEnd{w.viewer, w.host} {
		for lane, line := range map[Lane]*silentLine{LaneControl: end.control, LaneMedia: end.media} {
			ticket := end.keys.tickets.Control
			if lane == LaneMedia {
				ticket = end.keys.tickets.Media
			}
			if err := sess.Admit(end.role, lane, ticket, now); err != nil {
				t.Fatal(err)
			}
			hub, ok := w.relay.getOrCreateHub(sess)
			if !ok {
				t.Fatal("no hub")
			}
			lc := newLaneConn(line, end.role, lane, sess.limits)
			lc.paired = end.role == RoleViewer && lane == LaneControl
			if !hub.attach(lc) {
				t.Fatal("not attached")
			}
			w.relay.wg.Go(func() {
				defer hub.detach(lc)
				hub.serveLane(lc)
			})
		}
	}
	w.relay.wg.Go(w.viewer.run)
	w.relay.wg.Go(w.host.run)
	// The browser says every two seconds that it is there, and the PC asks for its grant every fifteen.
	w.relay.wg.Go(func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for n := 1; ; n++ {
			select {
			case <-tick.C:
				now := time.Now().UTC()
				if n%2 == 0 {
					_ = w.relay.Refresh(sess.ID(), now)
				}
				if n%15 == 0 {
					_ = sess.ExtendGrant(minTime(now.Add(44*time.Second), sess.HardExpiry()), now)
				}
			case <-w.relay.ctx.Done():
				return
			}
		}
	})
	w.wait(2 * time.Second)
	if !w.sess.CanForward(time.Now().UTC()) {
		t.Fatal("the session has not begun")
	}
	return w
}

// wait lets the world go on for exactly that long, until everything has happened.
func (w *silentWorld) wait(d time.Duration) {
	w.mu.Unlock()
	time.Sleep(d)
	synctest.Wait()
	w.mu.Lock()
}

func (w *silentWorld) alive(when string) {
	w.t.Helper()
	if status := w.sess.Status(time.Now().UTC()); status.State != StateActive || !status.ForwardingAllowed || w.viewer.lost+w.host.lost != "" {
		w.t.Fatalf("%s: %s %s, the viewer %q, the host %q", when, status.State, status.Reason, w.viewer.lost, w.host.lost)
	}
}

func (e *silentEnd) other() *silentEnd {
	if e.role == RoleViewer {
		return e.world.host
	}
	return e.world.viewer
}

func (e *silentEnd) give(reason string) {
	if e.lost == "" {
		e.lost = reason
	}
}

func (e *silentEnd) run() {
	var nonce string
	var asking <-chan time.Time
	var last time.Time
	own, expired := time.NewTimer(time.Hour), time.NewTimer(time.Hour)
	defer own.Stop()
	defer expired.Stop()
	take := func(wire []byte) { // A lease of its own, and the next question.
		var lease Lease
		if body, err := VerifySigned(e.world.auth.PublicKey(), wire); err != nil || json.Unmarshal(body, &lease) != nil || lease.Type != TypeLease || lease.Role != e.role {
			e.give("a wrong lease")
			return
		}
		e.leases, e.arrived = append(e.leases, lease), append(e.arrived, time.Now())
		// It counts from the question, so a late reply never gives any time back.
		if until := e.asked[lease.Seq].Add(time.Duration(lease.TTLMs) * time.Millisecond); until.After(e.ownUntil) {
			e.ownUntil = until
			own.Reset(time.Until(until))
		}
		if e.ready {
			e.media.sent <- append([]byte{silentLease}, wire...)
		}
		e.first = wire
	}
	challenged := func(value string) {
		nonce = value
		asking = time.After(max(0, 260*time.Millisecond-time.Since(last)))
	}
	for {
		var do func()
		select {
		case <-e.world.relay.ctx.Done():
			return
		case <-own.C:
			do = func() { e.give("its own lease has run out") }
		case <-expired.C:
			do = func() { e.give("the other lease has run out") }
		case <-asking:
			do = func() {
				asking = nil
				if e.stop != nil || e.lost != "" {
					return
				}
				last = time.Now()
				e.seq++
				e.asked[e.seq] = last
				wire, err := SignPayload(e.keys.signPriv, LeaseChallenge{Type: TypeChallenge, Digest: e.world.digest, Role: e.role, Seq: e.seq, Nonce: nonce})
				if err != nil {
					e.give(err.Error())
					return
				}
				e.control.sent <- wire
			}
		case frame := <-e.control.got:
			do = func() {
				if parts := bytes.Split(frame.wire, []byte("\n")); len(parts) == 3 {
					if e.pairs[string(frame.wire)] {
						return // The copy was quicker.
					}
					e.pairs[string(frame.wire)] = true
					take(parts[1])
					var next relayTestChallengeMsg
					_ = json.Unmarshal(parts[2], &next)
					challenged(next.Nonce)
					return
				}
				var plain relayTestChallengeMsg
				if json.Unmarshal(frame.wire, &plain) == nil && plain.Type == TypeServerChallenge {
					challenged(plain.Nonce)
					return
				}
				if plain.Type == TypeServerReady {
					e.ready = true
					e.media.sent <- append([]byte{silentLease}, e.first...)
					return
				}
				body, err := VerifySigned(e.world.auth.PublicKey(), frame.wire)
				var head struct {
					Type string `json:"type"`
				}
				if err != nil || json.Unmarshal(body, &head) != nil {
					e.give("a wrong signature")
					return
				}
				switch head.Type {
				case TypeLease:
					take(frame.wire)
				case TypeStop:
					e.stops++
					e.stop = new(StopNotice)
					_ = json.Unmarshal(body, e.stop)
					if e.confirmsStop {
						receipt := StopConfirmation{Type: TypeStopped, Digest: e.stop.Digest, Challenge: e.stop.Challenge}
						if e.wrongReceipt {
							receipt.Challenge = encodeB64URL(bytes.Repeat([]byte{7}, 32))
						} else {
							e.receipts++
						}
						wire, _ := SignPayload(e.keys.signPriv, receipt)
						e.control.sent <- wire
					}
				case TypeEnded:
					e.ends++
					e.ended = new(EndedNotice)
					_ = json.Unmarshal(body, e.ended)
				}
			}
		case frame := <-e.media.got:
			do = func() {
				if frame.typ == websocket.MessageText { // The copy of a pair whose original has not come.
					e.copies++
					if parts := bytes.Split(frame.wire, []byte("\n")); len(parts) == 3 && !e.pairs[string(frame.wire)] {
						e.pairs[string(frame.wire)] = true
						take(parts[1])
						var next relayTestChallengeMsg
						_ = json.Unmarshal(parts[2], &next)
						challenged(next.Nonce)
					}
					return
				}
				if frame.wire[0] != silentLease {
					e.received = append(e.received, frame.wire)
					return
				}
				var lease Lease
				if body, err := VerifySigned(e.world.auth.PublicKey(), frame.wire[1:]); err != nil || json.Unmarshal(body, &lease) != nil || lease.Role != e.other().role {
					e.give("a wrong lease of the other end")
					return
				}
				if until := time.UnixMilli(lease.ExpiresMs); until.After(e.otherUntil) {
					e.otherUntil = until
					expired.Reset(time.Until(until))
				}
			}
		}
		e.world.mu.Lock()
		do()
		e.world.mu.Unlock()
	}
}

// event is one small frame with its number, as an input event or a receipt would be.
func silentEvent(n uint32, size int) []byte {
	made := bytes.Repeat([]byte{'e'}, size)
	binary.BigEndian.PutUint32(made[1:], n)
	return made
}

const largestPicture = 245_760

var silences = []struct {
	name                                       string
	viewerUp, viewerDown, hostUp, hostDown     bool // Control.
	viewerUpM, viewerDownM, hostUpM, hostDownM bool // Media.
}{
	{name: "viewer control", viewerUp: true, viewerDown: true},
	{name: "viewer control, only towards the relay", viewerUp: true},
	{name: "viewer control, only from the relay", viewerDown: true},
	{name: "viewer media", viewerUpM: true, viewerDownM: true},
	{name: "viewer media, only towards the relay", viewerUpM: true},
	{name: "viewer media, only from the relay", viewerDownM: true},
	{name: "viewer, both lanes", viewerUp: true, viewerDown: true, viewerUpM: true, viewerDownM: true},
	{name: "viewer, nothing is taken", viewerDown: true, viewerDownM: true},
	{name: "viewer, nothing arrives", viewerUp: true, viewerUpM: true},
	{name: "host control", hostUp: true, hostDown: true},
	{name: "host control, only towards the relay", hostUp: true},
	{name: "host control, only from the relay", hostDown: true},
	{name: "host media", hostUpM: true, hostDownM: true},
	{name: "host media, only towards the relay", hostUpM: true},
	{name: "host media, only from the relay", hostDownM: true},
	{name: "host, both lanes", hostUp: true, hostDown: true, hostUpM: true, hostDownM: true},
	{name: "host, nothing is taken", hostDown: true, hostDownM: true},
	{name: "host, nothing arrives", hostUp: true, hostUpM: true},
	{name: "everything", viewerUp: true, viewerDown: true, viewerUpM: true, viewerDownM: true, hostUp: true, hostDown: true, hostUpM: true, hostDownM: true},
}

func (w *silentWorld) silence(index int, d time.Duration) {
	s := silences[index]
	of := func(silent bool) time.Duration {
		if silent {
			return d
		}
		return 0
	}
	w.viewer.control.quiet(of(s.viewerUp), of(s.viewerDown))
	w.viewer.media.quiet(of(s.viewerUpM), of(s.viewerDownM))
	w.host.control.quiet(of(s.hostUp), of(s.hostDown))
	w.host.media.quiet(of(s.hostUpM), of(s.hostDownM))
}

// Eight seconds without a word on any lane, with the largest picture on its way and everything that a technician can still send
// until the viewer notices: 24 events at once and 120 more a second, for 1.5 s. Afterwards the session lives, nothing is missing
// or out of order, and the leases are as long as before.
func TestConsoleV2SurvivesEightSecondsOfSilence(t *testing.T) {
	for index, silent := range silences {
		for _, phase := range []time.Duration{0, 130 * time.Millisecond, 259 * time.Millisecond} { // Where in a renewal it begins.
			t.Run(silent.name+" "+phase.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					w := newSilentWorld(t, PayloadConsoleV2)
					w.wait(phase)
					w.silence(index, 8*time.Second)
					picture := bytes.Repeat([]byte{'p'}, largestPicture)
					w.host.media.sent <- picture
					events := uint32(0)
					say := func() {
						w.viewer.media.sent <- silentEvent(events, 233)
						events++
					}
					for range 24 {
						say()
					}
					for range 180 {
						w.wait(time.Second / 120)
						say()
					}
					w.wait(8*time.Second - 180*(time.Second/120) - time.Millisecond)
					w.alive("at the end of the silence")
					w.wait(time.Second)
					w.alive("a second later")
					if len(w.viewer.received) != 1 || !bytes.Equal(w.viewer.received[0], picture) {
						t.Fatalf("the viewer has %d pictures", len(w.viewer.received))
					}
					if len(w.host.received) != int(events) {
						t.Fatalf("the host has %d of %d events", len(w.host.received), events)
					}
					for n, event := range w.host.received {
						if !bytes.Equal(event, silentEvent(uint32(n), 233)) {
							t.Fatalf("event %d is out of order", n)
						}
					}
					for _, end := range []*silentEnd{w.viewer, w.host} {
						if last := end.leases[len(end.leases)-1]; last.TTLMs < 9_999 || last.TTLMs > 10_000 {
							t.Fatalf("the last lease of the %s has %d ms", end.role, last.TTLMs)
						}
					}
				})
			})
		}
	}
}

// What is longer than a lease ends the session, and nothing that arrives later brings it back.
func TestConsoleV2EndsWhenTheSilenceIsTooLong(t *testing.T) {
	for index, silent := range silences {
		if silent.name != "viewer, both lanes" && silent.name != "host, both lanes" && silent.name != "host control" && silent.name != "everything" {
			continue
		}
		t.Run(silent.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newSilentWorld(t, PayloadConsoleV2)
				w.silence(index, 12*time.Second)
				w.host.media.sent <- bytes.Repeat([]byte{'p'}, largestPicture)
				w.wait(9 * time.Second)
				w.alive("after nine seconds")
				w.wait(1500 * time.Millisecond)
				if status := w.sess.Status(time.Now().UTC()); status.State == StateActive || status.ForwardingAllowed || status.StopConfirmed {
					t.Fatalf("after 10.5 s: %+v", status)
				}
				count := func() int {
					return len(w.viewer.leases) + len(w.host.leases) + len(w.viewer.received) + len(w.host.received)
				}
				through := count()
				w.viewer.media.sent <- silentEvent(1, 233)
				w.host.media.sent <- silentEvent(1, 233)
				w.wait(10 * time.Second)
				if status := w.sess.Status(time.Now().UTC()); (status.State != StateExpired && status.State != StateStopped) || status.ForwardingAllowed || status.StopConfirmed {
					t.Fatalf("after the silence: %+v", status)
				}
				if count() != through {
					t.Fatal("something came through after the end")
				}
				if confirmed, ok := <-w.sess.Result(); !ok || confirmed {
					t.Fatal("nobody has confirmed that it stopped")
				}
			})
		})
	}
}

// The first console payload and plain sessions keep the limits that they have always had.
func TestOlderSessionsStillEndAfterThreeSeconds(t *testing.T) {
	for _, payload := range []Payload{PayloadNone, PayloadConsoleV1} {
		for index, silent := range silences {
			if silent.name != "viewer, both lanes" && silent.name != "host, both lanes" && silent.name != "everything" {
				continue
			}
			t.Run(string(payload)+"/"+silent.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					w := newSilentWorld(t, payload)
					for _, end := range []*silentEnd{w.viewer, w.host} {
						if last := end.leases[len(end.leases)-1]; last.TTLMs < 2_999 || last.TTLMs > 3_000 {
							t.Fatalf("the last lease of the %s has %d ms", end.role, last.TTLMs)
						}
					}
					w.silence(index, 2500*time.Millisecond)
					w.wait(4 * time.Second)
					w.alive("after two and a half seconds")
					w.silence(index, 3500*time.Millisecond)
					w.wait(3200 * time.Millisecond)
					if status := w.sess.Status(time.Now().UTC()); status.State == StateActive {
						t.Fatalf("after 3.2 s: %+v", status)
					}
				})
			})
		}
	}
}

// A whole session on the line that was measured: silent for 5.8 s in every 64. No phase of the renewals is spared.
func TestConsoleV2HoldsOnTheMeasuredLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newSilentWorld(t, PayloadConsoleV2)
		for n := 0; time.Since(w.began) < 28*time.Minute; n++ {
			w.silence(n%len(silences), 5800*time.Millisecond)
			w.host.media.sent <- silentEvent(uint32(n), largestPicture)
			w.wait(64*time.Second + time.Duration(n*37%260)*time.Millisecond)
			w.alive(silences[n%len(silences)].name)
			if len(w.viewer.received) != n+1 || !bytes.Equal(w.viewer.received[n], silentEvent(uint32(n), largestPicture)) {
				t.Fatalf("picture %d has not arrived", n)
			}
		}
		// Between two silences every lease has its full length, also right before the PC gets its next grant.
		short := 0
		for _, end := range []*silentEnd{w.viewer, w.host} {
			for _, lease := range end.leases {
				if lease.TTLMs > 10_000 {
					t.Fatalf("a lease of %d ms", lease.TTLMs)
				}
				if lease.TTLMs < 9_999 {
					short++
				}
			}
		}
		if short != 0 {
			t.Fatalf("%d leases were shorter", short)
		}
	})
}

// A reply that was held up says the same as when it was signed. What it was worth has gone by.
func TestDelayedReplyKeepsItsFirstEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newSilentWorld(t, PayloadConsoleV2)
		before := len(w.host.leases)
		w.host.control.quiet(0, 8*time.Second)
		w.wait(7900 * time.Millisecond)
		if len(w.host.leases) != before {
			t.Fatal("a reply has come through the silence")
		}
		promised := w.sess.Status(time.Now().UTC()).HostLeaseExpires
		w.wait(100 * time.Millisecond)
		if len(w.host.leases) != before+1 && len(w.host.leases) != before+2 {
			t.Fatalf("%d replies at the end of the silence", len(w.host.leases)-before)
		}
		late, at := w.host.leases[before], w.host.arrived[before]
		if late.ExpiresMs != promised.UnixMilli() || time.UnixMilli(late.ExpiresMs).Sub(at) > 2300*time.Millisecond {
			t.Fatalf("the late reply is good for another %v", time.UnixMilli(late.ExpiresMs).Sub(at))
		}
	})
}

// After a silence an end can have one question and a Stop on their way, never more. The limits on the control lane leave room for
// that at every moment of a session, however the line delays them.
func TestControlLaneTakesWhatHasWaited(t *testing.T) {
	for _, stall := range []time.Duration{0, time.Second, 3600 * time.Millisecond, 5800 * time.Millisecond, 8 * time.Second} {
		for _, trip := range []time.Duration{0, 20 * time.Millisecond, 200 * time.Millisecond} {
			frames := newRateBucket(ctrlBurstFrames, ctrlFramesPerSec)
			at := time.Unix(1_800_000_000, 0)
			sent, arrived, least := at, at, float64(ctrlBurstFrames)
			for n := range 7000 { // Thirty minutes.
				sent = maxTime(sent.Add(260*time.Millisecond), arrived.Add(trip))
				delay := trip / 2
				if stall != 0 && n%40 == 0 {
					delay += stall
				} else if n%3 == 0 {
					delay += 150 * time.Millisecond
				}
				arrived = maxTime(arrived, sent.Add(delay))
				if !frames.allow(arrived, 1) {
					t.Fatalf("question %d refused after a silence of %v", n, stall)
				}
				least = min(least, frames.tokens)
			}
			if least < 4 {
				t.Fatalf("only %.1f places left for a Stop after a silence of %v", least, stall)
			}
		}
	}
}

// While an ordinary frame waits on a silent line, Stop keeps its three seconds, and the lane is free again when they are over.
func TestStopIsNotHeldUpByAWaitingWrite(t *testing.T) {
	for _, payload := range []Payload{PayloadConsoleV1, PayloadConsoleV2} {
		for _, back := range []bool{false, true} {
			name := string(payload) + " silent to the end"
			if back {
				name = string(payload) + " back in time"
			}
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					w := newSilentWorld(t, payload)
					silent := 9 * time.Second
					if back {
						silent = 2500 * time.Millisecond
					}
					w.host.control.quiet(0, silent)
					w.wait(time.Second) // The reply to the next question waits now.
					w.relay.mu.Lock()
					writer := w.relay.hubs[w.sess.ID()].lanes[1][0].writerDone
					w.relay.mu.Unlock()
					w.viewer.control.sent <- []byte(`{"type":"stop"}`)
					w.wait(10 * time.Millisecond)
					if w.viewer.stop == nil || w.sess.CanForward(time.Now().UTC()) {
						t.Fatal("the viewer does not know that it stops")
					}
					w.wait(3*time.Second - 20*time.Millisecond)
					status := w.sess.Status(time.Now().UTC())
					if back {
						if status.State != StateStopped || !status.StopConfirmed || w.viewer.ended == nil || !w.viewer.ended.Confirmed {
							t.Fatalf("the PC has confirmed it: %+v", status)
						}
						return
					}
					// The first payload may give up sooner, because its write had three seconds from its own beginning.
					if status.State != StateStopping && (payload == PayloadConsoleV2 || status.State != StateStopped || status.StopConfirmed) {
						t.Fatalf("before the time is over: %+v", status)
					}
					w.wait(200 * time.Millisecond)
					if status = w.sess.Status(time.Now().UTC()); status.State != StateStopped || status.StopConfirmed || w.viewer.ended == nil || w.viewer.ended.Confirmed {
						t.Fatalf("after the time is over: %+v", status)
					}
					select {
					case <-writer:
					default:
						t.Fatal("the lane still waits")
					}
				})
			})
		}
	}
}

// The frames that may wait or arrive at once have a limit for every payload, and so have their bytes.
func TestQueuesKeepTheirLimits(t *testing.T) {
	for _, test := range []struct {
		payload       Payload
		queued, burst int
	}{{PayloadNone, 64, 240}, {PayloadConsoleV1, 64, 240}, {PayloadConsoleV2, 512, 512}} {
		for _, role := range []Role{RoleViewer, RoleHost} {
			lane := newLaneConn(newSilentLine(LaneMedia), role, LaneMedia, test.payload.limits())
			frames, _, _, _ := laneRateLimits(lane)
			allowed, at := 0, time.Unix(1_800_000_000, 0)
			for frames.allow(at, 1) {
				allowed++
			}
			if cap(lane.sendCh) != test.queued || allowed != test.burst || lane.maxOutQueueByte != map[Role]int64{RoleViewer: 4 << 20, RoleHost: 512 << 10}[role] {
				t.Fatalf("%q %s: %d waiting, %d at once, %d bytes", test.payload, role, cap(lane.sendCh), allowed, lane.maxOutQueueByte)
			}
		}
	}
	for name, flood := range map[string]func(w *silentWorld){
		"too many frames": func(w *silentWorld) {
			w.host.media.quiet(0, 8*time.Second)
			for n := range uint32(600) {
				w.viewer.media.sent <- silentEvent(n, 200)
				if n%200 == 0 {
					w.wait(time.Second) // Never more at once than it may send.
				}
			}
		},
		"too many bytes": func(w *silentWorld) {
			w.viewer.media.quiet(0, 8*time.Second)
			for n := range uint32(20) {
				w.host.media.sent <- silentEvent(n, largestPicture)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newSilentWorld(t, PayloadConsoleV2)
				flood(w)
				w.wait(time.Second)
				if status := w.sess.Status(time.Now().UTC()); status.State == StateActive || status.ForwardingAllowed {
					t.Fatalf("an endless queue: %+v", status)
				}
			})
		})
	}
}

// While only the control lane to the viewer is silent, copies over the media lane keep the session alive, and every original still
// arrives afterwards. The viewer has to know that many of them again. The relay's own queue for them has 24 places.
func TestCopiesWhileControlIsSilent(t *testing.T) {
	for _, test := range []struct {
		silent time.Duration
		copies int
	}{{5800 * time.Millisecond, 14}, {8 * time.Second, 19}, {9500 * time.Millisecond, 23}} {
		synctest.Test(t, func(t *testing.T) {
			w := newSilentWorld(t, PayloadConsoleV2)
			before := w.viewer.copies
			w.viewer.control.quiet(0, test.silent)
			w.wait(test.silent - time.Millisecond)
			if copies := w.viewer.copies - before; copies < test.copies-2 || copies > test.copies {
				t.Fatalf("%d copies in %v", copies, test.silent)
			}
			w.wait(time.Second)
			w.alive("after the originals")
		})
	}
}
