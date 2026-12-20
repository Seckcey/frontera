package tunnel

import (
	"bytes"
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Stop against the next frame when nothing more fits. One end takes nothing and has one frame in its hand, and the queue to it is
// full to the last place or to the last byte. Then both happen at the same instant, on goroutines that really run side by side.
// Whoever is first: nothing is forwarded any more, there is one outcome, it is final within three seconds, and it says "confirmed"
// only with the PC's signed receipt for exactly this Stop.
func TestStopAgainstTheNextFrameOfAFullQueue(t *testing.T) {
	const rounds = 24 // Each with another head start for one of the two.
	for _, to := range []Role{RoleHost, RoleViewer} {
		for _, full := range []string{"frames", "bytes"} {
			for _, by := range []string{"viewer", "gateway", "nobody"} { // Without a Stop the frame itself has to end it.
				for _, answer := range []string{"receipt", "nothing", "wrong receipt"} {
					for _, back := range []bool{false, true} { // The line comes back at that same instant.
						if back && by == "nobody" {
							continue // Then there is room again, and nothing has to end.
						}
						t.Run(fmt.Sprintf("%s to the %s, %s, %s, back %v", full, to, by, answer, back), func(t *testing.T) {
							t.Parallel()
							for round := range rounds {
								synctest.Test(t, func(t *testing.T) { stopAtTheLimit(t, to, full, by, answer, back, round) })
							}
						})
					}
				}
			}
		}
	}
}

func stopAtTheLimit(t *testing.T, to Role, full, by, answer string, back bool, round int) {
	w := newSilentWorld(t, PayloadConsoleV2)
	w.host.confirmsStop, w.host.wrongReceipt = answer != "nothing", answer == "wrong receipt"
	taker, giver := w.host, w.viewer
	if to == RoleViewer {
		taker, giver = giver, taker
	}
	w.relay.mu.Lock()
	hub := w.relay.hubs[w.sess.ID()]
	w.relay.mu.Unlock()
	hub.mu.Lock()
	lane := hub.lanes[roleIdx(to)][1]
	hub.mu.Unlock()
	w.wait(time.Duration(round*41) * time.Millisecond) // Another moment between two leases.

	// Most of it first, and the rest a second later, so that it never sends more at once than it may.
	const pause, instant = 1007 * time.Millisecond, time.Microsecond
	silent := time.Minute
	if back {
		silent = pause + instant
	}
	taker.media.quiet(0, silent)
	given := uint32(0)
	give := func(size int) {
		giver.media.sent <- silentEvent(given, size)
		given++
	}
	most := map[Role]int{RoleHost: 16_000, RoleViewer: 200_000}[to]
	fill := func(share int) {
		if full == "frames" {
			for range cap(lane.sendCh)*share/4 - len(lane.sendCh) {
				give(60)
			}
		} else {
			for left := int(lane.maxOutQueueByte)*share/4 - int(lane.queuedBytes.Load()); left > 0; {
				size := min(left, most)
				if rest := left - size; rest > 0 && rest < 5 { // No frame is smaller than its number.
					size -= 5
				}
				give(size)
				left -= size
			}
		}
		w.wait(0)
	}
	give(60)
	w.wait(0)
	if len(lane.sendCh) != 0 {
		t.Fatal("the end has nothing in its hand")
	}
	fill(2)
	w.wait(pause)
	fill(4)
	if frames, held := len(lane.sendCh), lane.queuedBytes.Load(); (full == "frames" && (frames != 512 || held >= lane.maxOutQueueByte)) ||
		(full == "bytes" && (held != lane.maxOutQueueByte || frames >= 512)) {
		t.Fatalf("not exactly full: %d frames, %d bytes", frames, held)
	}
	w.alive("full to the limit")

	at := time.Now().Add(instant)
	headStart := func(mine bool) {
		time.Sleep(time.Until(at))
		if mine {
			for range round * 3 {
				runtime.Gosched()
			}
		}
	}
	next := silentEvent(given, 60)
	var passed atomic.Int64
	passed.Store(-1)
	go func() {
		headStart(round%2 == 0)
		if by != "nobody" && round%3 == 2 { // It was let in right before Stop, and reaches the queue right after.
			hub.forwardMedia(giver.role, next)
			return
		}
		giver.media.sent <- next
	}()
	go func() {
		headStart(round%2 == 1)
		switch by {
		case "viewer":
			w.viewer.control.sent <- []byte(`{"type":"stop"}`)
		case "gateway":
			_, _ = w.sess.Stop(time.Now().UTC())
			passed.Store(taker.media.passed.Load())
		}
	}()
	type outcome struct {
		confirmed, only bool
		at              time.Time
	}
	outcomes := make(chan outcome, 1)
	go func() {
		confirmed, ok := <-w.sess.Result()
		when := time.Now()
		_, another := <-w.sess.Result()
		outcomes <- outcome{confirmed, ok && !another, when}
	}()

	w.wait(instant)
	if status := w.sess.Status(time.Now().UTC()); status.State == StateActive || status.ForwardingAllowed {
		t.Fatalf("it still forwards: %+v", status)
	}
	// The line may be back and ready for all of it. Only a frame that the writer already had in its hand can still go out.
	if before := passed.Load(); before >= 0 && taker.media.passed.Load() > before+1 {
		t.Fatalf("%d frames went out after Stop", taker.media.passed.Load()-before)
	}
	through := len(taker.received)
	if round%4 < 2 { // Otherwise nothing more arrives, and the relay has to find out by itself.
		giver.media.sent <- silentEvent(given+1, 60)
		w.wait(0)
		if len(taker.received) != through {
			t.Fatal("a later frame went through")
		}
	}
	if len(lane.sendCh) > 512 || lane.queuedBytes.Load() > lane.maxOutQueueByte {
		t.Fatalf("more than the limit: %d frames, %d bytes", len(lane.sendCh), lane.queuedBytes.Load())
	}
	if !back && through != 0 {
		t.Fatalf("%d frames went to an end that takes nothing", through)
	}
	for n, frame := range taker.received {
		if len(frame) < 5 || !bytes.Equal(frame, silentEvent(uint32(n), len(frame))) {
			t.Fatalf("frame %d is out of order", n)
		}
	}

	w.wait(3*time.Second - time.Millisecond)
	if answer == "nothing" && len(outcomes) != 0 {
		t.Fatal("over before the PC had its time")
	}
	w.wait(time.Millisecond + watchdogTick) // The relay looks at its sessions that often.
	var final outcome
	select {
	case final = <-outcomes:
	default:
		t.Fatalf("no outcome after three seconds: %+v", w.sess.Status(time.Now().UTC()))
	}
	check := func() {
		t.Helper()
		status := w.sess.Status(time.Now().UTC())
		evidence := answer == "receipt"
		if !final.only || final.confirmed != evidence || status.State != StateStopped || status.StopConfirmed != evidence || (w.host.receipts == 1) != evidence {
			t.Fatalf("confirmed %v with %d receipts: %+v", final.confirmed, w.host.receipts, status)
		}
		// Each end is told once that it stops and once how it ended. A PC with a wrong receipt is cut off, and the
		// session is over at once. Then that PC may miss the end, and the viewer a Stop that no longer counts.
		cut := answer == "wrong receipt"
		if w.viewer.stops > 1 || w.host.stops != 1 || w.viewer.ends != 1 || w.host.ends > 1 || (!cut && (w.viewer.stops == 0 || w.host.ends == 0)) ||
			(w.viewer.stop != nil && *w.viewer.stop != *w.host.stop) ||
			w.viewer.ended.Confirmed != evidence || w.viewer.ended.EndedMs > at.Add(3*time.Second).UnixMilli()+1 {
			t.Fatalf("the viewer was told %d and %d, the PC %d and %d: %+v", w.viewer.stops, w.viewer.ends, w.host.stops, w.host.ends, w.viewer.ended)
		}
		if w.host.ends == 1 && *w.viewer.ended != *w.host.ended {
			t.Fatalf("two outcomes: %+v and %+v", w.viewer.ended, w.host.ended)
		}
		w.relay.mu.Lock()
		left := len(w.relay.hubs) + len(w.relay.sessions)
		w.relay.mu.Unlock()
		if left != 0 || len(taker.received) != through {
			t.Fatalf("%d things are left, %d frames came later", left, len(taker.received)-through)
		}
	}
	check()
	if hub.forwardMedia(giver.role, silentEvent(given+2, 60)) {
		t.Fatal("the queue takes something after the end")
	}
	w.wait(time.Minute) // Also when the line is back and everything that waited could arrive.
	check()
}
