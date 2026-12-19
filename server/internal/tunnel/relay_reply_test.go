package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"
)

const pairedReplyOption = `,"reply":"paired-v1"`

func requestPairedReply(t *testing.T, env *relayTestEnv, v *relayTestPeer, digest string, seq uint64) []byte {
	t.Helper()
	wire, err := SignPayload(v.signPriv, LeaseChallenge{Type: TypeChallenge, Digest: digest, Role: RoleViewer, Seq: seq, Nonce: v.nextNonce})
	if err != nil {
		t.Fatal(err)
	}
	relayTestWriteText(t, v.ctrl, wire)
	first := relayTestReadText(t, v.ctrl, time.Second)
	parts := bytes.Split(first, []byte("\n"))
	if len(parts) != 3 || string(parts[0]) != "FR1" {
		t.Fatal("expected one renewal pair")
	}
	lease := relayTestVerifySigned[Lease](t, env.auth.PublicKey(), parts[1])
	if lease.Type != TypeLease || lease.Seq != seq || lease.Role != RoleViewer || lease.Nonce != v.nextNonce ||
		lease.Digest != digest || lease.TTLMs <= 0 || lease.TTLMs > MaxLeaseTTLMs {
		t.Fatal("wrong signed reply")
	}
	var next relayTestChallengeMsg
	if json.Unmarshal(parts[2], &next) != nil || next.Type != TypeServerChallenge || next.Nonce == v.nextNonce || next.Nonce == "" {
		t.Fatal("wrong following challenge")
	}
	v.nextNonce = next.Nonce
	return first
}

func TestPairedReplyOneExactCopyWithoutExtendingLifetime(t *testing.T) {
	env := relayTestNewEnv(t)
	sess := relayTestNewSession(t, env)
	viewer, host, digest := relayTestBootstrapWithOption(t, env, sess, pairedReplyOption)
	// A fast acknowledgment for seq 2 suppresses that copy.
	requestPairedReply(t, env, &viewer, digest, 2)
	started := time.Now()
	primary := requestPairedReply(t, env, &viewer, digest, 3)
	before := sess.Status(time.Now().UTC()).ViewerLeaseExpires
	copy := relayTestReadText(t, viewer.media, 1500*time.Millisecond)
	if !bytes.Equal(copy, primary) || time.Since(started) < 395*time.Millisecond {
		t.Fatal("early or different reply")
	}
	if after := sess.Status(time.Now().UTC()).ViewerLeaseExpires; !after.Equal(before) {
		t.Fatal("copy changed cutoff")
	}
	// The current grant gets just one copy. Binary data still works in both directions.
	time.Sleep(530 * time.Millisecond)
	relayTestAssertBinaryRelay(t, host.media, viewer.media, []byte{0x31})
	relayTestAssertBinaryRelay(t, viewer.media, host.media, []byte{0x41})
	requestPairedReply(t, env, &viewer, digest, 4)
	relayTestWriteText(t, viewer.ctrl, []byte(`{"type":"stop"}`))
	notice := relayTestVerifySigned[StopNotice](t, env.auth.PublicKey(), relayTestReadText(t, host.ctrl, time.Second))
	receipt, _ := SignPayload(host.signPriv, StopConfirmation{Type: TypeStopped, Digest: digest, Challenge: notice.Challenge})
	relayTestWriteText(t, host.ctrl, receipt)
	if confirmed, ok := <-sess.Result(); !ok || !confirmed {
		t.Fatal("expected signed shutdown")
	}
}

func TestPairedReplyDoesNotPermitViewerTextOnMedia(t *testing.T) {
	env := relayTestNewEnv(t)
	sess := relayTestNewSession(t, env)
	v, h, digest := relayTestBootstrapWithOption(t, env, sess, pairedReplyOption)
	primary := requestPairedReply(t, env, &v, digest, 2)
	relayTestWriteText(t, v.media, primary)
	stop := relayTestVerifySigned[StopNotice](t, env.auth.PublicKey(), relayTestReadText(t, h.ctrl, time.Second))
	if stop.Type != TypeStop || sess.CanForward(time.Now().UTC()) {
		t.Fatal("text was forwarded")
	}
}

func TestPairedReplyUnavailableOnOtherLanesOrInvalidAdmission(t *testing.T) {
	for _, tc := range []struct {
		role         Role
		path, option string
	}{
		{RoleHost, PathControl, pairedReplyOption}, {RoleHost, PathMedia, pairedReplyOption}, {RoleViewer, PathMedia, pairedReplyOption},
		{RoleViewer, PathControl, `,"reply":"wrong"`}, {RoleViewer, PathControl, pairedReplyOption + pairedReplyOption},
		{RoleViewer, PathControl, pairedReplyOption + `,"extra":true`},
	} {
		env := relayTestNewEnv(t)
		sess := relayTestNewSession(t, env)
		k, p, _ := relayTestGenKeys(t)
		tickets, err := sess.Register(tc.role, k, p, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		srv, name, origin := env.viewerSrv, relayTestViewerHost, relayTestViewerOrigin
		if tc.role == RoleHost {
			srv, name, origin = env.hostSrv, relayTestHostHTTP, relayTestHostOrigin
		}
		ticket := tickets.Control
		if tc.path == PathMedia {
			ticket = tickets.Media
		}
		conn := relayTestAdmitWithOption(t, srv, name, origin, tc.path, sess.IDString(), ticket, tc.option)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, _, err = conn.Read(ctx)
		timedOut := ctx.Err() != nil
		cancel()
		if timedOut || err == nil {
			t.Fatalf("expected prompt rejection, got %v", err)
		}
	}
}
