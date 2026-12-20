package managed

import (
	"crypto/ed25519"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/tunnel"
)

// forEachConsole runs a test for all payloads that follow the Windows screen. Until a session runs they differ only in their name.
func forEachConsole(t *testing.T, test func(t *testing.T, kind tunnel.Payload)) {
	for _, kind := range []tunnel.Payload{tunnel.PayloadConsoleV1, tunnel.PayloadConsoleV2, tunnel.PayloadConsoleV3} {
		t.Run(string(kind), func(t *testing.T) { test(t, kind) })
	}
}

// What the PC's parts speak is settled when they register. A request of the other payload is refused at every step and changes
// nothing, whichever of the two the PC has.
func TestConsolePayloadsNeverMix(t *testing.T) {
	forEachConsole(t, func(t *testing.T, kind tunnel.Payload) {
		other := map[tunnel.Payload]tunnel.Payload{tunnel.PayloadConsoleV1: tunnel.PayloadConsoleV2, tunnel.PayloadConsoleV2: tunnel.PayloadConsoleV3, tunnel.PayloadConsoleV3: tunnel.PayloadConsoleV2}[kind]
		w := newConsoleWorldOf(t, kind).open()
		ask := func(payload map[string]any) staffTunnelResponse { // The same request of the other payload comes first.
			t.Helper()
			wrong := maps.Clone(payload)
			wrong["payload"] = other
			if got, _ := w.post(wrong); got.State != staffTunnelUnavailableState {
				t.Fatalf("%s as %s = %+v", payload["op"], other, got)
			}
			got, _ := w.post(payload)
			if got.State == staffTunnelUnavailableState {
				t.Fatalf("%s as %s is refused", payload["op"], kind)
			}
			return got
		}
		poll := func(state string) staffTunnelResponse {
			t.Helper()
			w.seq++
			return ask(w.pollPayload(state, 5, w.seq))
		}
		again := ask(w.payload("registration_open", map[string]any{"public_key": w.dev.pubHex, "nonce": strings.Repeat("11", 32), "candidate_sha256": w.candidate}))
		if again.Lease != w.lease || again.Payload != kind {
			t.Fatalf("the same registration again = %+v", again)
		}
		poll("locked") // The first one makes it known.
		poll("locked")
		w.status("ready", "locked")
		attempt := ask(w.payload("connect", map[string]any{"binding": w.dev.bindingHex, "admission_revision": 5})).Attempt
		w.working = attempt
		launch := poll("starting")
		proved := ask(w.payload("prove", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "signature": w.dev.signHexChallenge(t, launch.Challenge)}))
		host, viewer := newTestEndpointKeys(t), newTestEndpointKeys(t)
		ask(w.payload("register_host", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "session": proved.Session, "kx": host.kxB64, "sign": host.signB64,
			"signature": w.dev.signHostRegistration(t, proved.Registration, host.kx, host.sign)}))
		if kind == tunnel.PayloadConsoleV3 {
			poll("active")
		}
		ask(w.payload("progress", map[string]any{"binding": w.dev.bindingHex, "attempt": attempt}))
		ask(w.payload("viewer", map[string]any{"binding": w.dev.bindingHex, "attempt": attempt, "kx": viewer.kxB64, "sign": viewer.signB64}))
		challenge := ask(w.payload("challenge_media", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "session": proved.Session}))
		ask(w.payload("renew_media", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "session": proved.Session, "signature": w.dev.signHexChallenge(t, challenge.Challenge)}))
		if w.h.attempt == nil || w.h.attempt.payload != kind || w.h.attempt.scope.payload != kind {
			t.Fatal("the session has lost its payload")
		}
	})
}

// An answer with another payload than its request never leaves the gateway.
func TestConsoleAnswersAreCheckedForTheirPayload(t *testing.T) {
	asked := func(op string, kind tunnel.Payload) staffTunnelRequest {
		return staffTunnelRequest{milepostRequest: milepostRequest{op: op}, payload: kind, admissionRevision: 5, reportSeq: 6}
	}
	forEachConsole(t, func(t *testing.T, kind tunnel.Payload) {
		for _, said := range []tunnel.Payload{tunnel.PayloadNone, tunnel.PayloadConsoleV1, tunnel.PayloadConsoleV2, tunnel.PayloadConsoleV3, "frontera_console_v4"} {
			for op, resp := range map[string]staffTunnelResponse{
				"poll":          {State: "registered", Payload: said, AdmissionRevision: 5, ReportSeq: 6},
				"prove":         {State: "register_required", Registration: &staffTunnelRegistrationResponse{Payload: said, AdmissionRevision: 5}},
				"register_host": {State: "connected", Bootstrap: &staffTunnelBootstrap{Payload: said}},
				"viewer":        {State: "connected", Bootstrap: &staffTunnelBootstrap{Payload: said}},
			} {
				if _, ok := takeConsoleFields(asked(op, kind), &resp); ok != (said == kind) {
					t.Errorf("%s with %q: %v", op, said, ok)
				}
			}
			resp := staffTunnelResponse{State: "waiting", Payload: said, ConsoleState: "paused", AdmissionRevision: 5}
			if _, ok := takeConsoleFields(asked("status", tunnel.PayloadNone), &resp); ok != said.Console() {
				t.Errorf("status with %q: %v", said, ok)
			}
		}
	})
}

// The whole gateway at its real pace: the PC reports every second and asks for its next grant every 15 s, the browser speaks every
// two. Both ends get their full lease for each question, also right before a grant and when the PC's request takes 12 s.
func TestConsoleLeasesHoldBetweenTwoGrants(t *testing.T) {
	for _, late := range []time.Duration{0, 12 * time.Second} {
		forEachConsole(t, func(t *testing.T, kind tunnel.Payload) {
			t.Parallel()
			consoleLeasesHold(t, kind, late)
		})
	}
}

func consoleLeasesHold(t *testing.T, kind tunnel.Payload, late time.Duration) {
	full := map[tunnel.Payload]int64{tunnel.PayloadConsoleV1: 3_000, tunnel.PayloadConsoleV2: 10_000, tunnel.PayloadConsoleV3: 10_000}[kind]
	w, keys, sess, proved := admittedConsole(t, kind)
	attempt := w.working
	digest, err := sess.ManifestDigestString()
	if err != nil {
		t.Fatal(err)
	}

	began, seq, shortest := w.clock.Now(), uint64(0), full
	lease := func(role tunnel.Role) int64 {
		t.Helper()
		now := w.clock.Now()
		nonce, err := sess.IssueChallenge(role, now)
		if err != nil {
			t.Fatalf("after %v: %v", now.Sub(began), err)
		}
		asked, err := tunnel.SignPayload(keys[role].signPriv, tunnel.LeaseChallenge{Type: tunnel.TypeChallenge, Digest: digest, Role: role, Seq: seq, Nonce: nonce})
		if err != nil {
			t.Fatal(err)
		}
		wire, err := sess.IssueLease(role, asked, now)
		if err != nil {
			t.Fatalf("after %v: %v", now.Sub(began), err)
		}
		body, err := tunnel.VerifySigned(sess.AuthorityPublicKey(), wire)
		var got tunnel.Lease
		if err != nil || json.Unmarshal(body, &got) != nil {
			t.Fatal("a lease that nobody can read")
		}
		return got.TTLMs
	}
	speak := func() string {
		got, _ := w.post(w.payload("progress", map[string]any{"binding": w.dev.bindingHex, "attempt": attempt}))
		return got.State
	}
	polled, spoke, renewed, renewals := began, began, began, 0
	for w.clock.Now().Sub(began) < 100*time.Second {
		now := w.clock.Now()
		if now.Sub(polled) >= time.Second {
			polled = now
			w.report("active", 5)
		}
		if now.Sub(spoke) >= 2*time.Second {
			spoke = now
			if state := speak(); state != "authorized" {
				t.Fatalf("progress = %s", state)
			}
		}
		if now.Sub(renewed) >= 15*time.Second+late {
			renewed = now.Add(-late)
			challenge, _ := w.post(w.payload("challenge_media", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "session": proved.Session}))
			if got, _ := w.post(w.payload("renew_media", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "session": proved.Session,
				"signature": w.dev.signHexChallenge(t, challenge.Challenge)})); got.State != "renewed" {
				t.Fatalf("renew_media = %+v", got)
			}
			renewals++
		}
		seq++
		shortest = min(shortest, lease(tunnel.RoleHost), lease(tunnel.RoleViewer))
		w.clock.Advance(260 * time.Millisecond)
	}
	if shortest < full-1 || shortest > full || renewals < 5 { // A lease ends on a whole millisecond, never later.
		t.Fatalf("the shortest lease had %d of %d ms, with %d grants", shortest, full, renewals)
	}

	// When the PC no longer reports, its last grant ends every lease, however long one may be.
	until := w.h.attempt.grantExpiry
	if left := until.Sub(w.clock.Now()); left <= 10*time.Second || left > milepostOnlineLifetime {
		t.Fatalf("%v of the grant left", left)
	}
	for ; w.clock.Now().Before(until); w.clock.Advance(min(time.Second, until.Sub(w.clock.Now()))) {
		if state := speak(); state != "authorized" {
			t.Fatalf("progress = %s", state)
		}
		seq++
		want := min(full, until.Sub(w.clock.Now()).Milliseconds())
		if got := lease(tunnel.RoleHost); got > want || got < want-500 { // The session's own clock also runs on between two steps.
			t.Fatalf("a lease of %d ms with %d ms of the grant left", got, want)
		}
		lease(tunnel.RoleViewer)
	}
	if state := speak(); state != staffTunnelUnavailableState || sess.CanForward(w.clock.Now()) {
		t.Fatalf("after the last grant = %s", state)
	}
}

func admittedConsole(t *testing.T, kind tunnel.Payload) (*consoleWorld, map[tunnel.Role]testEndpointKeys, *tunnel.Session, staffTunnelResponse) {
	t.Helper()
	w := newConsoleWorldOf(t, kind).open()
	w.report("locked", 5)
	attempt := w.connect(5).Attempt
	w.working = attempt
	launch, _ := w.report("starting", 5)
	proved, _ := w.post(w.payload("prove", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "signature": w.dev.signHexChallenge(t, launch.Challenge)}))
	keys := map[tunnel.Role]testEndpointKeys{tunnel.RoleHost: newTestEndpointKeys(t), tunnel.RoleViewer: newTestEndpointKeys(t)}
	host, viewer := keys[tunnel.RoleHost], keys[tunnel.RoleViewer]
	registered, _ := w.post(w.payload("register_host", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "session": proved.Session, "kx": host.kxB64, "sign": host.signB64,
		"signature": w.dev.signHostRegistration(t, proved.Registration, host.kx, host.sign)}))
	if kind == tunnel.PayloadConsoleV3 {
		w.report("active", 5)
	}
	connected, _ := w.post(w.payload("viewer", map[string]any{"binding": w.dev.bindingHex, "attempt": attempt, "kx": viewer.kxB64, "sign": viewer.signB64}))
	if registered.State != "connected" || connected.State != "connected" {
		t.Fatalf("not connected: %+v %+v", registered, connected)
	}
	sess := w.h.attempt.sess
	for role, boot := range map[tunnel.Role]*staffTunnelBootstrap{tunnel.RoleHost: registered.Bootstrap, tunnel.RoleViewer: connected.Bootstrap} {
		for lane, ticket := range map[tunnel.Lane]string{tunnel.LaneControl: boot.Tickets.Control, tunnel.LaneMedia: boot.Tickets.Media} {
			if err := sess.Admit(role, lane, ticket, w.clock.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}
	return w, keys, sess, proved
}

func TestDirectManagedResult(t *testing.T) {
	for _, what := range []string{"host first", "viewer first", "no host", "no viewer", "invalid", "control lost", "no receipt"} {
		t.Run(what, func(t *testing.T) {
			w, keys, sess, _ := admittedConsole(t, tunnel.PayloadConsoleV3)
			now := w.clock.Now()
			notice, err := sess.Stop(now)
			n, e := tunnel.DecodeDirect(notice, tunnel.DirectAuthority)
			if err != nil || e != nil || n.Op != tunnel.DirectStop {
				t.Fatal("missing challenge")
			}
			// Anchor the played return trip to the authority's signed millisecond.
			now = time.UnixMilli(int64(n.Started) + 1)
			roles := []tunnel.Role{tunnel.RoleHost, tunnel.RoleViewer}
			if what == "viewer first" {
				roles[0], roles[1] = roles[1], roles[0]
			}
			for _, role := range roles {
				if what == "no receipt" || what == "no viewer" && role == tunnel.RoleViewer || what == "no host" && role == tunnel.RoleHost {
					continue
				}
				r := tunnel.DirectRecord{Digest: n.Digest, Challenge: n.Challenge, Flags: 7, Settled: 1, Role: tunnel.DirectHost, Op: tunnel.DirectHostStopped}
				if role == tunnel.RoleViewer {
					r.Role, r.Op = tunnel.DirectViewer, tunnel.DirectViewerStopped
				}
				text, err := r.SigningBytes()
				if err != nil {
					t.Fatal(err)
				}
				r.Signature = ed25519.Sign(keys[role].signPriv, text)
				wire, err := r.Encode()
				if err != nil {
					t.Fatal(err)
				}
				if what == "invalid" && role == tunnel.RoleViewer {
					wire[len(wire)-1] ^= 1
				}
				if what == "control lost" && role == tunnel.RoleViewer {
					sess.Disconnect(role, tunnel.LaneControl, now)
				}
				if err := sess.ConfirmDirectStop(role, wire, now); err != nil && (what == "viewer first" || what == "host first") {
					t.Fatal(err)
				}
			}
			sess.Status(now.Add(3 * time.Second))
			want := "stop_unconfirmed"
			if what == "viewer first" || what == "host first" {
				want = "stop_confirmed"
			}
			for i := 0; i < 2; i++ {
				reply, _ := w.post(w.payload("stop", map[string]any{"binding": w.dev.bindingHex, "attempt": w.working}))
				if reply.State != want || sess.VerifiedStopResult() != (want == "stop_confirmed") {
					t.Fatalf("decision %d: %s, want %s", i, reply.State, want)
				}
			}
		})
	}
}
