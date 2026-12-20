package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

type terminalTestSocket struct {
	closed       chan struct{}
	closeOnce    sync.Once
	writes       chan []byte
	blockedFrame []byte
	releaseWrite chan struct{}
}

func newTerminalTestSocket() *terminalTestSocket {
	return &terminalTestSocket{closed: make(chan struct{}), writes: make(chan []byte, 4)}
}

func (*terminalTestSocket) SetReadLimit(int64) {}

func (c *terminalTestSocket) Read(ctx context.Context) (websocket.MessageType, []byte, error) {
	select {
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *terminalTestSocket) Write(ctx context.Context, _ websocket.MessageType, wire []byte) error {
	c.writes <- bytes.Clone(wire)
	if bytes.Equal(wire, c.blockedFrame) {
		select {
		case <-c.releaseWrite:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (c *terminalTestSocket) CloseNow() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func terminalTestFrame(t *testing.T, c *terminalTestSocket, want []byte) {
	t.Helper()
	select {
	case wire := <-c.writes:
		if !bytes.Equal(wire, want) {
			t.Fatal("writer attempted a different signed frame")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("writer did not attempt the signed frame")
	}
}

func terminalTestStartLane(hub *sessionHub, lane *laneConn) {
	hub.relay.wg.Go(func() {
		defer hub.detach(lane)
		hub.serveLane(lane)
	})
}

func terminalTestConfirmedHub(t *testing.T) (*sessionHub, *laneConn, *terminalTestSocket, []byte, []byte) {
	t.Helper()
	auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
	acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
	acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)
	r := NewRelay()
	t.Cleanup(func() { _ = r.Close() })
	mediaCtx, mediaCancel := context.WithCancel(r.ctx)
	termCtx, termCancel := context.WithCancel(r.ctx)
	hub := &sessionHub{relay: r, sess: sess, manifestSent: true, mediaCtx: mediaCtx, mediaCancel: mediaCancel,
		termCtx: termCtx, termCancel: termCancel}
	// Register without a watchdog so the drain must stage Ended.
	r.hubs[sess.ID()] = hub
	viewerSocket, hostSocket := newTerminalTestSocket(), newTerminalTestSocket()
	viewerLane := newLaneConn(viewerSocket, RoleViewer, LaneControl, sess.limits)
	hostLane := newLaneConn(hostSocket, RoleHost, LaneControl, sess.limits)
	if !hub.attach(viewerLane) || !hub.attach(hostLane) {
		t.Fatal("attach terminal test lanes")
	}
	terminalTestStartLane(hub, hostLane)
	now = clk.Set(now.Add(200 * time.Millisecond))
	stop, err := sess.Stop(now)
	if err != nil {
		t.Fatal(err)
	}
	hub.syncState(now)
	terminalTestFrame(t, hostSocket, stop)
	stopBody, err := VerifySigned(auth.PublicKey(), stop)
	if err != nil {
		t.Fatal(err)
	}
	var notice StopNotice
	if err := json.Unmarshal(stopBody, &notice); err != nil {
		t.Fatal(err)
	}
	receipt, err := SignPayload(host.signPriv, StopConfirmation{Type: TypeStopped, Digest: notice.Digest, Challenge: notice.Challenge})
	if err != nil {
		t.Fatal(err)
	}
	ended, err := sess.ConfirmStop(receipt, clk.Set(now.Add(10*time.Millisecond)))
	if err != nil {
		t.Fatal(err)
	}
	if confirmed := <-sess.Result(); !confirmed {
		t.Fatal("expected a confirmed authority result")
	}
	return hub, viewerLane, viewerSocket, stop, ended
}

func TestDrainTerminalControls(t *testing.T) {
	for _, tc := range []struct {
		name       string
		forceClose bool
		duration   time.Duration
	}{
		{name: "WaitsForBlockedWriter", duration: 2 * time.Second},
		{name: "TimeoutAllowsImmediateClose", forceClose: true, duration: 250 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub, lane, viewer, stop, ended := terminalTestConfirmedHub(t)
			viewer.blockedFrame, viewer.releaseWrite = ended, make(chan struct{})
			// The viewer begins writing its original queued Stop after confirmation.
			terminalTestStartLane(hub, lane)
			terminalTestFrame(t, viewer, stop)
			ctx, cancel := context.WithTimeout(t.Context(), tc.duration)
			defer cancel()
			drained := make(chan struct{})
			go func() {
				hub.relay.DrainTerminalControls(ctx)
				close(drained)
			}()
			terminalTestFrame(t, viewer, ended)
			select {
			case <-hub.termCtx.Done():
			case <-time.After(2 * time.Second):
				t.Fatal("hub did not reach terminal state")
			}
			select {
			case <-drained:
				t.Fatal("drain finished while the dequeued Ended frame was blocked")
			case <-time.After(25 * time.Millisecond):
			}
			if !tc.forceClose {
				close(viewer.releaseWrite)
			}
			select {
			case <-drained:
			case <-time.After(2 * time.Second):
				t.Fatal("drain did not finish")
			}
			if tc.forceClose {
				if !errors.Is(ctx.Err(), context.DeadlineExceeded) || hub.relay.ctx.Err() != nil {
					t.Fatal("drain must observe its deadline while leaving the relay open")
				}
				started := time.Now()
				if err := hub.relay.Close(); err != nil || time.Since(started) > 750*time.Millisecond {
					t.Fatalf("immediate Relay.Close did not cancel the blocked writer: %v", err)
				}
			}
			select {
			case <-lane.writerDone:
			default:
				t.Fatal("control writer exit was not published")
			}
		})
	}
}

func TestConfirmedViewerStopWriteBudgetRetainsSignedDeadline(t *testing.T) {
	hub, _, _, _, _ := terminalTestConfirmedHub(t)
	sess := hub.sess
	if budget, ok := sess.ctrlWriteBudget(ctrlFrameStop, RoleViewer); !ok || budget != terminalWriteTimeout {
		t.Fatalf("viewer Stop budget = %v, %v; want terminal timeout", budget, ok)
	}
	if _, ok := sess.ctrlWriteBudget(ctrlFrameStop, RoleHost); ok {
		t.Fatal("host Stop must not be written after confirmation")
	}
	clk := sess.clock.(*testClock)
	clk.Set(sess.stopDeadline.Add(-time.Millisecond))
	if budget, ok := sess.ctrlWriteBudget(ctrlFrameStop, RoleViewer); !ok || budget != time.Millisecond {
		t.Fatalf("viewer Stop budget = %v, %v; want remaining signed window", budget, ok)
	}
	clk.Set(sess.stopDeadline)
	if _, ok := sess.ctrlWriteBudget(ctrlFrameStop, RoleViewer); ok {
		t.Fatal("viewer Stop must not be written at its signed deadline")
	}
}
