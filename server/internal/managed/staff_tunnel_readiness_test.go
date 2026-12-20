package managed

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/tunnel"
)

const staffTunnelConsolePayload = "frontera_console_v2"

// A PC that offers sessions which follow its Windows screen, against the real broker.
type consoleWorld struct {
	t         *testing.T
	cfg       StaffTunnelConfig
	relay     *tunnel.Relay
	clock     *testTunnelClock
	h         *StaffTunnelHandler
	dev       testDeviceIdentity
	gen       int64
	candidate string
	lease     string
	seq       int64
	working   string // What the PC names while it is busy.
	kind      tunnel.Payload
}

func newConsoleWorld(t *testing.T) *consoleWorld {
	return newConsoleWorldOf(t, staffTunnelConsolePayload)
}

func newConsoleWorldOf(t *testing.T, kind tunnel.Payload) *consoleWorld {
	t.Helper()
	cfg, relay := defaultTestConfig(t)
	w := &consoleWorld{t: t, cfg: cfg, relay: relay, clock: newTestTunnelClock(), dev: newTestDeviceIdentity(t), gen: 77, candidate: strings.Repeat("ab", 32), working: strings.Repeat("77", milepostAttemptBytes), kind: kind}
	h, err := newStaffTunnelHandler(cfg, w.clock.Now, w.clock.Mono)
	if err != nil {
		t.Fatal(err)
	}
	w.h = h
	t.Cleanup(func() { _ = h.Shutdown(context.Background()) })
	return w
}

func (w *consoleWorld) payload(op string, extra map[string]any) map[string]any {
	made := baseOpPayload(w.cfg.Scope, w.gen, op, RoleTech)
	if op != "status" && op != "stop" && op != "registration_status" {
		made["payload"] = w.kind
	}
	maps.Copy(made, extra)
	return made
}

func (w *consoleWorld) post(payload map[string]any) (staffTunnelResponse, map[string]any) {
	w.t.Helper()
	return postStaffTunnel(w.t, w.h, payload)
}

func (w *consoleWorld) open() *consoleWorld {
	w.t.Helper()
	resp, raw := w.post(w.payload("registration_open", map[string]any{"public_key": w.dev.pubHex, "nonce": strings.Repeat("11", 32), "candidate_sha256": w.candidate}))
	if resp.State != "opened" || resp.Payload != w.kind || resp.CandidateSHA256 != w.candidate {
		w.t.Fatalf("registration_open = %+v", resp)
	}
	assertExactJSONKeys(w.t, raw, "protocol", "state", "nonce", "generation", "binding", "lease", "payload", "candidate_sha256")
	w.lease = resp.Lease
	return w
}

func (w *consoleWorld) pollPayload(state string, revision, seq int64) map[string]any {
	made := w.payload("poll", map[string]any{"public_key": w.dev.pubHex, "lease": w.lease, "console_state": state, "admission_revision": revision, "report_seq": seq})
	if state == "starting" || state == "active" {
		made["attempt"] = w.working
	}
	return made
}

// report says it in order, and expects the broker to take it.
func (w *consoleWorld) report(state string, revision int64) (staffTunnelResponse, map[string]any) {
	w.t.Helper()
	w.seq++
	resp, raw := w.post(w.pollPayload(state, revision, w.seq))
	if resp.Payload != w.kind || resp.AdmissionRevision != uint64(revision) || resp.ReportSeq != uint64(w.seq) {
		w.t.Fatalf("report %s %d = %+v", state, revision, resp)
	}
	return resp, raw
}

func (w *consoleWorld) status(state, console string) staffTunnelResponse {
	w.t.Helper()
	resp, raw := w.post(w.payload("status", nil))
	if resp.State != state || resp.ConsoleState != console || resp.Payload != w.kind {
		w.t.Fatalf("status = %+v, want %s %s", resp, state, console)
	}
	if state == "ready" {
		assertExactJSONKeys(w.t, raw, "protocol", "state", "payload", "console_state", "admission_revision", "binding")
	} else {
		assertExactJSONKeys(w.t, raw, "protocol", "state", "payload", "console_state", "admission_revision")
	}
	return resp
}

func (w *consoleWorld) connect(revision int64) staffTunnelResponse {
	w.t.Helper()
	resp, raw := w.post(w.payload("connect", map[string]any{"binding": w.dev.bindingHex, "admission_revision": revision}))
	if resp.State == "pending" {
		assertExactJSONKeys(w.t, raw, "protocol", "state", "attempt")
	}
	return resp
}

func TestConsoleReadinessIsWhatThePCSays(t *testing.T) {
	forEachConsole(t, func(t *testing.T, kind tunnel.Payload) {
		w := newConsoleWorldOf(t, kind).open()
		for _, state := range []string{"checking", "paused", "ordinary", "unverified", "remote", "multiple", "unsupported", "unavailable", "starting", "active", "cleanup"} {
			resp, raw := w.report(state, 5)
			assertExactJSONKeys(t, raw, "protocol", "state", "payload", "admission_revision", "report_seq")
			if resp.State != "registered" {
				t.Fatalf("poll = %+v", resp)
			}
			w.status("waiting", state)
			if got := w.connect(5); got.State != staffTunnelUnavailableState {
				t.Fatalf("connect while %s = %+v", state, got)
			}
		}
		for _, state := range []string{"prelogon", "locked", "desktop"} {
			w.report(state, 6)
			if got := w.status("ready", state); got.Binding != w.dev.bindingHex || got.AdmissionRevision != 6 {
				t.Fatalf("ready = %+v", got)
			}
		}

		// It has to say so again and again. Then it counts again at once.
		w.report("locked", 6)
		w.clock.Advance(staffTunnelConsoleFreshness - time.Millisecond)
		w.status("ready", "locked")
		w.clock.Advance(time.Millisecond)
		w.status("waiting", "checking")
		if got := w.connect(6); got.State != staffTunnelUnavailableState {
			t.Fatalf("connect on an old report = %+v", got)
		}
		w.report("locked", 6)
		w.status("ready", "locked")

		// An old or repeated report says nothing, and it does not keep the registration alive either.
		expires := w.h.online.expiresAt
		w.clock.Advance(time.Second)
		for _, stale := range []map[string]any{w.pollPayload("paused", 6, w.seq), w.pollPayload("paused", 6, w.seq-1), w.pollPayload("paused", 5, w.seq+1)} {
			if got, _ := w.post(stale); got.State != staffTunnelUnavailableState {
				t.Fatalf("stale report = %+v", got)
			}
		}
		if !w.h.online.expiresAt.Equal(expires) {
			t.Fatal("a stale report has renewed the registration")
		}
		w.status("ready", "locked")

		// A lock report of the older kind neither holds it up nor helps it.
		legacy := baseOpPayload(w.cfg.Scope, w.gen, "console_locked", "")
		if got, _ := w.post(legacy); got.State != "locked" {
			t.Fatalf("console_locked = %+v", got)
		}
		w.status("ready", "locked")
		w.report("paused", 7)
		w.post(legacy)
		w.status("waiting", "paused")
	})
}

func TestConsoleAndOlderRegistrationsNeverServeEachOther(t *testing.T) {
	forEachConsole(t, func(t *testing.T, kind tunnel.Payload) {
		// A console registration, and requests of the older kind.
		w := newConsoleWorldOf(t, kind).open()
		w.report("locked", 3)
		without := func(payload map[string]any, names ...string) map[string]any {
			for _, name := range names {
				delete(payload, name)
			}
			return payload
		}
		for name, payload := range map[string]map[string]any{
			"poll":    without(w.pollPayload("locked", 3, w.seq+1), "payload", "console_state", "admission_revision", "report_seq"),
			"connect": without(w.payload("connect", map[string]any{"binding": w.dev.bindingHex}), "payload"),
		} {
			if got, _ := w.post(payload); got.State != staffTunnelUnavailableState {
				t.Fatalf("older %s = %+v", name, got)
			}
		}
		w.status("ready", "locked")

		// The same lease with other parts, or of the other kind.
		for _, payload := range []map[string]any{
			w.payload("registration_open", map[string]any{"public_key": w.dev.pubHex, "nonce": strings.Repeat("11", 32), "candidate_sha256": strings.Repeat("cd", 32)}),
			without(w.payload("registration_open", map[string]any{"public_key": w.dev.pubHex, "nonce": strings.Repeat("11", 32)}), "payload"),
		} {
			if got, _ := w.post(payload); got.State != staffTunnelUnavailableState {
				t.Fatalf("another registration under the same nonce = %+v", got)
			}
		}

		// An older registration, and requests of the new kind.
		old := newConsoleWorldOf(t, kind)
		poll := testStaffTunnelPoll(t, old.h, old.cfg.Scope, old.gen, old.dev)
		old.lease = poll["lease"].(string)
		if got, _ := old.post(old.pollPayload("locked", 3, 1)); got.State != staffTunnelUnavailableState {
			t.Fatalf("console poll on an older lease = %+v", got)
		}
		if got, _ := old.post(poll); got.State != "registered" || got.Payload != "" {
			t.Fatalf("older poll = %+v", got)
		}
		if got, _ := old.post(old.pollPayload("locked", 3, 1)); got.State != staffTunnelUnavailableState {
			t.Fatalf("console poll on an older registration = %+v", got)
		}
		if got := old.connect(3); got.State != staffTunnelUnavailableState {
			t.Fatalf("console connect on an older registration = %+v", got)
		}
		got, raw := old.post(old.payload("status", nil))
		assertExactJSONKeys(t, raw, "protocol", "state", "binding")
		if got.State != "ready" {
			t.Fatalf("older status = %+v", got)
		}
	})
}

func TestConsoleRequestFieldsAreExact(t *testing.T) {
	forEachConsole(t, func(t *testing.T, kind tunnel.Payload) {
		w := newConsoleWorldOf(t, kind).open()
		valid := map[string]map[string]any{
			"registration_open": w.payload("registration_open", map[string]any{"public_key": w.dev.pubHex, "nonce": strings.Repeat("11", 32), "candidate_sha256": w.candidate}),
			"poll":              w.pollPayload("locked", 3, 4),
			"connect":           w.payload("connect", map[string]any{"binding": w.dev.bindingHex, "admission_revision": 3}),
			"progress":          w.payload("progress", map[string]any{"binding": w.dev.bindingHex, "attempt": strings.Repeat("22", 16)}),
		}
		parses := func(payload map[string]any) bool {
			body, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			_, ok := parseStaffTunnelRequest(body)
			return ok
		}
		for op, payload := range valid {
			if !parses(payload) {
				t.Fatalf("%s is refused", op)
			}
			for name := range payload {
				less := maps.Clone(payload)
				delete(less, name)
				if parses(less) && (op != "progress" || name != "payload") { // That one is a request of the older kind.
					t.Errorf("%s without %s is accepted", op, name)
				}
			}
			for name, value := range map[string]any{"extra": 1, "payload": "frontera_console_v4", "candidate_sha256": strings.Repeat("0", 64), "console_state": "open", "admission_revision": 0, "report_seq": -1} {
				more := maps.Clone(payload)
				more[name] = value
				if parses(more) {
					t.Errorf("%s with %s = %v is accepted", op, name, value)
				}
			}
		}
		// What cleans up and what asks in general is the same for both kinds.
		for _, op := range []string{"status", "stop", "registration_status", "console_locked"} {
			payload := baseOpPayload(w.cfg.Scope, w.gen, op, RoleTech)
			payload["payload"] = kind
			if parses(payload) {
				t.Errorf("%s takes a payload", op)
			}
		}
	})
}

func TestConsoleReservationEndsWithItsNumber(t *testing.T) {
	for name, test := range map[string]struct {
		state    string
		revision int64
		lives    bool
		other    bool
	}{
		"the same":                      {"locked", 5, true, false},
		"another one is starting":       {"starting", 5, false, true},
		"it runs, long before its keys": {"active", 5, false, false},
		"it is starting":                {"starting", 5, true, false},
		"somebody unlocked it":          {"ordinary", 6, false, false},
		"somebody paused it":            {"paused", 5, false, false},
		"locked, but not all the while": {"locked", 6, false, false},
		"nobody can tell":               {"unverified", 5, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			w := newConsoleWorld(t).open()
			w.report("locked", 5)
			for _, wrong := range []int64{4, 6} {
				if got := w.connect(wrong); got.State != staffTunnelUnavailableState {
					t.Fatalf("connect for %d = %+v", wrong, got)
				}
			}
			asked := w.connect(5)
			if asked.State != "pending" {
				t.Fatalf("connect = %+v", asked)
			}
			w.working = asked.Attempt
			if test.other {
				w.working = strings.Repeat("66", milepostAttemptBytes)
			}
			w.status("waiting", "starting")
			if got := w.connect(5); got.State != staffTunnelUnavailableState {
				t.Fatalf("a second connect = %+v", got)
			}
			resp, raw := w.report(test.state, test.revision)
			if !test.lives {
				if resp.State != "registered" || w.h.attempt != nil {
					t.Fatalf("poll = %+v, and the attempt is still there", resp)
				}
				return
			}
			assertExactJSONKeys(t, raw, "protocol", "state", "attempt", "user_id", "role", "challenge", "payload", "admission_revision", "report_seq")
			if resp.State != "launch" || resp.Attempt != asked.Attempt {
				t.Fatalf("poll = %+v", resp)
			}
		})
	}
}

func TestConsoleSessionCarriesItsPayloadToTheEnd(t *testing.T) {
	forEachConsole(t, func(t *testing.T, kind tunnel.Payload) {
		w := newConsoleWorldOf(t, kind).open()
		w.report("prelogon", 9)
		attempt := w.connect(9).Attempt
		w.working = attempt
		launch, _ := w.report("starting", 9)
		if launch.State != "launch" {
			t.Fatalf("poll = %+v", launch)
		}
		both := func(op string, extra map[string]any) (staffTunnelResponse, map[string]any) {
			t.Helper()
			payload := w.payload(op, extra)
			older := maps.Clone(payload)
			delete(older, "payload")
			if got, _ := w.post(older); got.State != staffTunnelUnavailableState {
				t.Fatalf("%s without the payload = %+v", op, got)
			}
			return w.post(payload)
		}
		proved, _ := both("prove", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "signature": w.dev.signHexChallenge(t, launch.Challenge)})
		if proved.State != "register_required" || proved.Registration.Payload != kind || proved.Registration.AdmissionRevision != 9 {
			t.Fatalf("prove = %+v %+v", proved, proved.Registration)
		}
		host := newTestEndpointKeys(t)
		registered, _ := both("register_host", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "session": proved.Session, "kx": host.kxB64, "sign": host.signB64,
			"signature": w.dev.signHostRegistration(t, proved.Registration, host.kx, host.sign)})
		if registered.State != "connected" || registered.Bootstrap.Payload != kind {
			t.Fatalf("register_host = %+v", registered)
		}
		same := map[string]any{"binding": w.dev.bindingHex, "attempt": attempt}
		before := "authorized"
		if kind == tunnel.PayloadConsoleV3 {
			before = "pending"
			viewer := newTestEndpointKeys(t)
			if got, _ := both("viewer", map[string]any{"binding": w.dev.bindingHex, "attempt": attempt, "kx": viewer.kxB64, "sign": viewer.signB64}); got.State == "connected" {
				t.Fatal("viewer before active report")
			}
		}
		if got, _ := both("progress", same); got.State != before {
			t.Fatalf("progress = %+v", got)
		}

		// Its keys are known, but it runs only when the PC says so.
		w.status("waiting", "starting")
		if launch, _ = w.report("starting", 9); launch.State != "registered" || w.h.attempt == nil {
			t.Fatalf("poll = %+v", launch)
		}
		w.status("waiting", "starting")
		// Bind v3 at first activation. Later desktop revisions do not renegotiate a running grant.
		if kind == tunnel.PayloadConsoleV3 {
			w.report("active", 9)
			if got, _ := both("progress", same); got.State != "authorized" {
				t.Fatal("missing active authorization")
			}
			w.status("waiting", "active")
		}
		// From here on the PC itself decides what may be seen. Another number, a pause or an open desktop ends nothing.
		for _, state := range []string{"active", "ordinary", "paused", "active"} {
			w.report(state, 12)
			w.status("waiting", "active")
		}
		viewer := newTestEndpointKeys(t)
		claim := map[string]any{"kx": viewer.kxB64, "sign": viewer.signB64}
		maps.Copy(claim, same)
		connected, _ := both("viewer", claim)
		if connected.State != "connected" || connected.Bootstrap.Payload != kind || connected.Bootstrap.Binding != registered.Bootstrap.Binding {
			t.Fatalf("viewer = %+v", connected)
		}
		challenge, _ := both("challenge_media", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "session": proved.Session})
		if challenge.State != "renewal" {
			t.Fatalf("challenge_media = %+v", challenge)
		}
		if got, _ := both("renew_media", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "session": proved.Session, "signature": w.dev.signHexChallenge(t, challenge.Challenge)}); got.State != "renewed" {
			t.Fatalf("renew_media = %+v", got)
		}
		w.report("ordinary", 13)
		if got := w.connect(13); got.State != staffTunnelUnavailableState {
			t.Fatalf("a second session = %+v", got)
		}
	})
}

// The Agent computes the same ones, so they may never move.
var consoleScopeDigests = map[string]string{
	"older":          "2bb7c92267d6db2e69faac31ad8d7c98fb6b0f5ce142e816e163b1967a7be0f1",
	"console":        "00a0e6a62a813da374c46635a4d517f524452eff1cee6f5c4693c02f28b94991",
	"another number": "95a2a3506cd35a44230fdd8251878ab50c7410a7c239889d2b22c92fe9ebdc8a",
	"other parts":    "09359cae37128660f2c05ff7a59adfc4a8863d3e1f0b47a64e5612b85bb6a603",
	"second payload": "4705dc18f5469142e2c945c9a27579e6062e4f1005efd729e4ce8e5cca034c5b",
}

// The number and the parts are in the digest that both ends and the relay sign, and the older digest is what it always was.
func TestConsoleScopeHasItsOwnDigest(t *testing.T) {
	scope := staffTunnelScope{staffID: 1, enrollment: Enrollment{Destination: Destination{TenantID: 2, ClientID: 3, AgentID: 4}, Generation: 5, DeviceKeyHash: [32]byte{6}}, sessionID: [16]byte{7}, hardDeadlineMs: 1_800_000_000_000,
		role: RoleTech, attempt: [16]byte{8}, launchNonce: [32]byte{9}, authorityKey: [32]byte{10}, viewerOrigin: "https://viewer.example.com", hostOrigin: staffTunnelHostOrigin, hostSocketTarget: "wss://relay.example.net"}
	if !scope.valid() {
		t.Fatal("the scope is not valid")
	}
	seen := map[[32]byte]string{{}: "nothing"}
	for name, made := range map[string]staffTunnelScope{
		"older":          scope,
		"console":        scope.withConsole(tunnel.PayloadConsoleV1, [32]byte{1}, 1),
		"another number": scope.withConsole(tunnel.PayloadConsoleV1, [32]byte{1}, 2),
		"other parts":    scope.withConsole(tunnel.PayloadConsoleV1, [32]byte{2}, 1),
		"second payload": scope.withConsole(tunnel.PayloadConsoleV2, [32]byte{1}, 1),
	} {
		digest := made.bindingBytes()
		if other, taken := seen[digest]; taken {
			t.Fatalf("%s has the digest of %s", name, other)
		}
		seen[digest] = name
		if hex.EncodeToString(digest[:]) != consoleScopeDigests[name] {
			t.Errorf("the digest of %s is %s", name, hex.EncodeToString(digest[:]))
		}
	}
	for name, made := range map[string]staffTunnelScope{
		"no parts": scope.withConsole(tunnel.PayloadConsoleV2, [32]byte{}, 1), "no number": scope.withConsole(tunnel.PayloadConsoleV2, [32]byte{1}, 0),
		"no payload": scope.withConsole(tunnel.PayloadNone, [32]byte{1}, 1), "an unknown payload": scope.withConsole("frontera_console_v4", [32]byte{1}, 1),
	} {
		if made.valid() || made.bindingBytes() != ([32]byte{}) {
			t.Fatalf("%s has a digest", name)
		}
	}
	half := scope
	half.admissionRevision = 1
	if half.valid() {
		t.Fatal("an older scope has a number")
	}
	unknown := scope
	unknown.payload = "frontera_console_v4"
	if unknown.valid() || unknown.bindingBytes() != ([32]byte{}) {
		t.Fatal("a scope with an unknown payload")
	}
}

// prepare brings one session to where the host's keys are registered and the PC has not yet said that it runs.
func (w *consoleWorld) prepare(revision int64) string {
	w.t.Helper()
	w.report("locked", revision)
	attempt := w.connect(revision).Attempt
	w.working = attempt
	launch, _ := w.report("starting", revision)
	proved, _ := w.post(w.payload("prove", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "signature": w.dev.signHexChallenge(w.t, launch.Challenge)}))
	if proved.State != "register_required" {
		w.t.Fatalf("prove = %+v", proved)
	}
	host := newTestEndpointKeys(w.t)
	got, _ := w.post(w.payload("register_host", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "session": proved.Session, "kx": host.kxB64, "sign": host.signB64,
		"signature": w.dev.signHostRegistration(w.t, proved.Registration, host.kx, host.sign)}))
	if got.State != "connected" {
		w.t.Fatalf("register_host = %+v", got)
	}
	return attempt
}

// The keys of a session are registered before it begins. Until the PC says that it runs, whatever changes there still ends it.
func TestConsoleSessionCanBeTakenBackUntilItRuns(t *testing.T) {
	forEachConsole(t, func(t *testing.T, kind tunnel.Payload) {
		other := strings.Repeat("66", milepostAttemptBytes)
		for name, test := range map[string]struct {
			state    string
			revision int64
			working  string
			lives    bool
		}{
			"still starting": {"starting", 5, "", true},
			"it runs":        {"active", 5, "", true},
			"it runs, and Windows was unlocked since": {"active", 6, "", kind != tunnel.PayloadConsoleV3},
			"unlocked, and it may be shown":           {"desktop", 6, "", false},
			"unlocked":                                {"ordinary", 6, "", false},
			"paused":                                  {"paused", 6, "", false},
			"under another number":                    {"starting", 6, "", false},
			"another one starts":                      {"starting", 5, other, false},
			"another one runs":                        {"active", 5, other, false},
			"it was given up":                         {"locked", 5, "", false},
			"it is being cleaned":                     {"cleanup", 5, "", false},
		} {
			t.Run(name, func(t *testing.T) {
				w := newConsoleWorldOf(t, kind).open()
				w.t = t
				w.prepare(5)
				if test.working != "" {
					w.working = test.working
				}
				w.report(test.state, test.revision)
				if (w.h.attempt != nil) != test.lives {
					t.Fatalf("the session lives: %v", w.h.attempt != nil)
				}
				if test.lives {
					w.status("waiting", test.state)
				}
			})
		}
	})
}

// What the PC said before a session ended does not let the next one in, and a late word about the last one never counts for the next.
func TestConsoleNeedsANewReportAfterEachSession(t *testing.T) {
	forEachConsole(t, func(t *testing.T, kind tunnel.Payload) {
		w := newConsoleWorldOf(t, kind).open()
		w.report("locked", 5)
		first := w.connect(5).Attempt
		if launch, _ := w.report("locked", 5); launch.Attempt != first {
			t.Fatalf("poll = %+v", launch)
		}
		if got, _ := w.post(w.payload("stop", map[string]any{"binding": w.dev.bindingHex, "attempt": first})); got.State != "stopped" {
			t.Fatalf("stop = %+v", got)
		}
		w.status("waiting", "checking")
		if got := w.connect(5); got.State != staffTunnelUnavailableState {
			t.Fatalf("connect on the old report = %+v", got)
		}
		if got, _ := w.post(w.pollPayload("locked", 5, w.seq)); got.State != staffTunnelUnavailableState {
			t.Fatalf("the old report again = %+v", got)
		}
		w.working = first
		w.report("starting", 5)
		w.status("waiting", "starting")
		w.report("locked", 5)
		second := w.connect(5).Attempt
		if second == "" || second == first {
			t.Fatalf("the next one = %q", second)
		}
		if late, _ := w.report("starting", 5); late.State != "registered" || late.Attempt != "" {
			t.Fatalf("a late word about the first one got %+v", late)
		}
	})
}

// Once the PC has named a session, it has taken it. When it then says that it is free again, that session is over and is not offered again.
func TestConsoleLaunchIsOfferedOnce(t *testing.T) {
	w := newConsoleWorld(t).open()
	w.report("locked", 5)
	w.working = w.connect(5).Attempt
	for _, state := range []string{"locked", "locked", "starting", "starting"} { // The answer can get lost on its way.
		if launch, _ := w.report(state, 5); launch.State != "launch" || launch.Attempt != w.working {
			t.Fatalf("%s got %+v", state, launch)
		}
	}
	if again, _ := w.report("locked", 5); again.State != "registered" || again.Attempt != "" || w.h.attempt != nil {
		t.Fatalf("given up, and still offered: %+v", again)
	}
	w.status("waiting", "checking")
	w.report("locked", 5)
	w.status("ready", "locked")
}

// A request that fails on its way has used up the report that let it in.
func TestConsoleConnectThatFailsNeedsANewReport(t *testing.T) {
	w := newConsoleWorld(t).open()
	w.report("locked", 5)
	ask := w.payload("connect", map[string]any{"binding": w.dev.bindingHex, "admission_revision": 5})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	connect := w.h.connectBroker
	w.h.connectBroker = func(inner context.Context, actor StaffID, dest Destination) (LaunchTicket, Audit) {
		cancel()
		return connect(inner, actor, dest)
	}
	if _, got, _ := postStaffTunnelContext(t, ctx, w.h, testStaffTunnelSecret, ask); got.State != staffTunnelUnavailableState || w.h.attempt != nil {
		t.Fatalf("a request that was given up = %+v", got)
	}
	w.h.connectBroker = connect
	w.status("waiting", "checking")
	if got := w.connect(5); got.State != staffTunnelUnavailableState {
		t.Fatalf("connect on the used report = %+v", got)
	}
	w.report("locked", 5)
	if got := w.connect(5); got.State != "pending" {
		t.Fatalf("connect on a new one = %+v", got)
	}
}
