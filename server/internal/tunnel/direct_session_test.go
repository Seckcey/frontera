package tunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestDirectTwoControlLanes(t *testing.T) {
	for _, tc := range []string{"host first", "viewer first", "identical", "different", "swapped", "other challenge", "other manifest", "forged", "host gone", "viewer gone", "media after", "media before", "before rollback", "rollback", "2999", "3000", "missing host", "missing viewer", "text proof", "wrong flags", "late settlement"} {
		t.Run(tc, func(t *testing.T) {
			_, clk, s, v, h, at := setupPayloadSession(t, PayloadConsoleV3, 0)
			if tc == "media before" {
				s.Disconnect(RoleViewer, LaneMedia, at)
			}
			if tc == "before rollback" {
				clk.AdvanceMonoRollbackWall(time.Millisecond, time.Millisecond)
				s.Status(at)
				at = clk.Advance(3 * time.Millisecond)
			}
			notice, e := s.Stop(at)
			n, err := DecodeDirect(notice, DirectAuthority)
			if e != nil || err != nil || n.Op != DirectStop || !directVerified(notice, DirectAuthority, s.verifyDirect) || s.CanForward(at) {
				t.Fatal("notice")
			}
			again, _ := s.Stop(at)
			if !bytes.Equal(again, notice) {
				t.Fatal("challenge changed")
			}
			sign := func(role DirectRole, delta uint16) []byte {
				key, op := h.signPriv, DirectHostStopped
				if role == DirectViewer {
					key, op = v.signPriv, DirectViewerStopped
				}
				r := DirectRecord{Op: op, Role: role, Digest: bytes.Clone(n.Digest), Challenge: bytes.Clone(n.Challenge), Flags: 7, Settled: delta}
				if tc == "other challenge" {
					r.Challenge[0] ^= 1
				}
				if tc == "other manifest" {
					r.Digest[0] ^= 1
				}
				text, err := r.SigningBytes()
				if err != nil {
					t.Fatal(err)
				}
				r.Signature = ed25519.Sign(key, text)
				b, err := r.Encode()
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			x, y := sign(DirectHost, 1), sign(DirectViewer, 2499)
			first, last := RoleHost, RoleViewer
			switch tc {
			case "viewer first", "missing host":
				first, last, x, y = last, first, y, x
			case "swapped":
				x, y = y, x
			case "forged":
				y[len(y)-1] ^= 1
			case "wrong flags":
				y[82] = 3
			case "late settlement":
				y[83], y[84] = 9, 196
			case "media after":
				s.Disconnect(RoleHost, LaneMedia, at)
				s.Disconnect(RoleViewer, LaneMedia, at)
			case "text proof":
				if _, err := s.ConfirmStop(x, at); err == nil {
					t.Fatal("legacy confirmation")
				}
				x = []byte("{}")
			}
			_ = s.ConfirmDirectStop(first, x, at)
			if s.VerifiedStopResult() {
				t.Fatal("one role")
			}
			switch tc {
			case "host gone":
				s.Disconnect(RoleHost, LaneControl, at)
			case "viewer gone":
				s.Disconnect(RoleViewer, LaneControl, at)
			case "identical":
				_ = s.ConfirmDirectStop(first, x, at)
			case "different":
				_ = s.ConfirmDirectStop(first, sign(DirectHost, 2), at)
			case "rollback":
				clk.AdvanceMonoRollbackWall(time.Millisecond, time.Millisecond)
			case "2999":
				at = clk.Advance(2999 * time.Millisecond)
			case "3000":
				at = clk.Advance(3 * time.Second)
			case "missing host", "missing viewer":
				at = clk.Advance(8 * time.Second)
			}
			_ = s.ConfirmDirectStop(last, y, at)
			want := tc == "before rollback" || tc == "host first" || tc == "viewer first" || tc == "identical" || tc == "media after" || tc == "2999"
			at = clk.Advance(8 * time.Second)
			end, _ := s.EndedNotification(at)
			r, err := DecodeDirect(end, DirectAuthority)
			if err != nil || r.Op != DirectEnded || !bytes.Equal(r.Challenge, n.Challenge) || !directVerified(end, DirectAuthority, s.verifyDirect) || (r.Reason == 1) != want || s.VerifiedStopResult() != want || s.Status(at).StopConfirmed != want || <-s.Result() != want {
				t.Fatalf("terminal disagreement: %v, reason %d", err, r.Reason)
			}
			_ = s.ConfirmDirectStop(first, x, at)
			repeated, _ := s.EndedNotification(at)
			if !bytes.Equal(end, repeated) {
				t.Fatal("terminal mutated")
			}
		})
	}
}

func TestDirectExpiryStillDrainsSignedEnd(t *testing.T) {
	for _, stopping := range []bool{false, true} {
		_, clk, s, _, _, at := setupPayloadSession(t, PayloadConsoleV3, 0)
		s.hardExpiry = at.Add(time.Second)
		if stopping {
			if _, err := s.Stop(at); err != nil {
				t.Fatal(err)
			}
		}
		at = clk.Advance(time.Second)
		wire, ok := s.EndedNotification(at)
		r, err := DecodeDirect(wire, DirectAuthority)
		if !ok || err != nil || r.Reason == 1 || !directVerified(wire, DirectAuthority, s.verifyDirect) || s.CanForward(at) {
			t.Fatal("expiry must produce a signed negative and revoke access")
		}
		for _, role := range []Role{RoleViewer, RoleHost} {
			if d, ok := s.ctrlWriteBudget(ctrlFrameEnded, role); !ok || d <= 0 || d > terminalWriteTimeout {
				t.Fatal("expiry suppressed terminal write")
			}
		}
	}
}

type inFlightControl struct {
	*terminalTestSocket
	stop context.CancelFunc
}

func (c *inFlightControl) Write(ctx context.Context, _ websocket.MessageType, _ []byte) error {
	c.stop()
	select {
	case <-time.After(500 * time.Millisecond):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestDirectOrdinaryWriteAtStop(t *testing.T) {
	_, _, s, _, _, _ := setupPayloadSession(t, PayloadConsoleV3, 0)
	media, stop := context.WithCancel(context.Background())
	defer stop()
	hub := sessionHub{sess: s, mediaCtx: media}
	conn := &inFlightControl{newTerminalTestSocket(), stop}
	if err := hub.writeControl(context.Background(), conn, []byte("test"), s.limits.write, ctrlFrameOrdinary); err != nil {
		t.Fatal("ordinary control was cut before the standard grace period", err)
	}
}

func TestDirectCombinedGrant(t *testing.T) {
	a, clk, s, v, h, now := setupPayloadSession(t, PayloadConsoleV3, 0)
	issue := func(r Role, who testEndpoint, seq uint64) { acquireLeaseHelper(t, a.PublicKey(), s, r, who, seq, now) }
	issue(RoleViewer, v, 1)
	issue(RoleHost, h, 1)
	now = clk.Advance(time.Second)
	issue(RoleViewer, v, 2)
	now = clk.Advance(time.Second)
	issue(RoleViewer, v, 3)
	issue(RoleHost, h, 2)
	now = clk.Advance(time.Second)
	issue(RoleViewer, v, 4)
	if !s.CanForward(now) || !s.direct.grant.Equal(now.Add(9*time.Second)) {
		t.Fatal("one role extended the combined grant")
	}
	now = clk.Advance(9 * time.Second)
	if s.CanForward(now) || s.Status(now).State != StateExpired {
		t.Fatal("expired grant")
	}
}

// No websocket, real clock or watchdog. Exercise the two production lane loops
// independently so that one receipt cannot close the other writer.
type directTestSocket struct {
	*terminalTestSocket
	input chan []byte
	kinds chan websocket.MessageType
}

func (c *directTestSocket) Read(ctx context.Context) (websocket.MessageType, []byte, error) {
	select {
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case raw := <-c.input:
		return websocket.MessageBinary, raw, nil
	}
}
func (c *directTestSocket) Write(ctx context.Context, kind websocket.MessageType, wire []byte) error {
	c.kinds <- kind
	return c.terminalTestSocket.Write(ctx, kind, wire)
}

func TestDirectControlDrains(t *testing.T) {
	for _, first := range []Role{RoleHost, RoleViewer} {
		t.Run(string(first), func(t *testing.T) {
			_, _, s, v, h, at := setupPayloadSession(t, PayloadConsoleV3, 0)
			relay := NewRelay()
			t.Cleanup(func() { _ = relay.Close() })
			media, cancelMedia := context.WithCancel(relay.ctx)
			term, cancelTerm := context.WithCancel(relay.ctx)
			hub := &sessionHub{relay: relay, sess: s, manifestSent: true, bootstrapped: true, mediaCtx: media, mediaCancel: cancelMedia, termCtx: term, termCancel: cancelTerm}
			relay.hubs[s.ID()] = hub
			sockets := map[Role]*directTestSocket{}
			for _, role := range []Role{RoleViewer, RoleHost} {
				sock := &directTestSocket{newTerminalTestSocket(), make(chan []byte, 2), make(chan websocket.MessageType, 4)}
				sockets[role] = sock
				lane := newLaneConn(sock, role, LaneControl, s.limits)
				if !hub.attach(lane) {
					t.Fatal("control admission")
				}
				terminalTestStartLane(hub, lane)
			}
			idle := newTerminalTestSocket()
			mediaLane := newLaneConn(idle, RoleViewer, LaneMedia, s.limits)
			if !hub.attach(mediaLane) {
				t.Fatal("media admission")
			}
			stop, err := s.Stop(at)
			if err != nil {
				t.Fatal(err)
			}
			hub.syncState(at)
			if hub.forwarding.Load() || media.Err() == nil {
				t.Fatal("media still allowed")
			}
			select {
			case <-idle.closed:
				t.Fatal("media close raced Stop")
			default:
			}
			for _, sock := range sockets {
				terminalTestFrame(t, sock.terminalTestSocket, stop)
				if <-sock.kinds != websocket.MessageBinary {
					t.Fatal("text stop")
				}
			}
			n, err := DecodeDirect(stop, DirectAuthority)
			if err != nil {
				t.Fatal(err)
			}
			send := func(role Role) {
				r := DirectRecord{Op: DirectHostStopped, Role: DirectHost, Digest: n.Digest, Challenge: n.Challenge, Settled: 1, Flags: 7}
				key := h.signPriv
				if role == RoleViewer {
					r.Op, r.Role, key = DirectViewerStopped, DirectViewer, v.signPriv
				}
				text, err := r.SigningBytes()
				if err != nil {
					t.Fatal(err)
				}
				r.Signature = ed25519.Sign(key, text)
				wire, err := r.Encode()
				if err != nil {
					t.Fatal(err)
				}
				sockets[role].input <- wire
			}
			send(first)
			if first == RoleViewer {
				send(RoleHost)
			} else {
				send(RoleViewer)
			}
			select {
			case confirmed := <-s.Result():
				if !confirmed {
					t.Fatal("unconfirmed")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("control drain blocked")
			}
			ended, ok := s.EndedNotification(at)
			if !ok || !s.VerifiedStopResult() {
				t.Fatal("missing signed decision")
			}
			for _, sock := range sockets {
				terminalTestFrame(t, sock.terminalTestSocket, ended)
				if <-sock.kinds != websocket.MessageBinary {
					t.Fatal("text end")
				}
				_ = sock.CloseNow()
			}
			select {
			case <-idle.closed:
			case <-time.After(3 * time.Second):
				t.Fatal("media survived terminal")
			}
			hub.detach(mediaLane)
		})
	}
}
