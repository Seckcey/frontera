package managed

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	unavailableBody = `{"state":"unavailable"}` + "\n"
	unconfirmedBody = `{"state":"stop_unconfirmed"}` + "\n"
	confirmedBody   = `{"state":"stop_confirmed"}` + "\n"
)

// receiptTestMedia is a synthetic transport. Setting ended models a host or
// viewer Stop on the signaling socket, after which only the test supplies the
// host receipt. Like the real transport, its methods run under the adapter
// lock, so tests change its fields only while holding that lock.
type receiptTestMedia struct {
	id          string
	receipt     chan bool
	viewer      bool
	ended       bool
	endOnExtend bool
	during      func()
	grants      int
}

func (m *receiptTestMedia) StartManagedMedia(id string, _ time.Time) (string, <-chan bool, bool) {
	return m.start(id)
}

func (m *receiptTestMedia) StartAssignedMedia(id string, _ time.Time) (string, <-chan bool, bool) {
	return m.start(id)
}

func (m *receiptTestMedia) start(id string) (string, <-chan bool, bool) {
	if m.id != "" {
		return "", nil, false
	}
	m.id, m.receipt, m.viewer, m.ended, m.endOnExtend = id, make(chan bool, 1), false, false, false
	m.grants++
	return "synthetic-host", m.receipt, true
}

func (m *receiptTestMedia) live(id string) bool { return id != "" && id == m.id && !m.ended }

func (m *receiptTestMedia) ClaimManagedViewer(id string) (string, bool) {
	if !m.live(id) || m.viewer {
		return "", false
	}
	m.viewer = true
	m.grants++
	return "synthetic-viewer", true
}

func (m *receiptTestMedia) RefreshManagedMedia(id string) bool { return m.renew(id, false) }
func (m *receiptTestMedia) ManagedMediaActive(id string) bool  { return m.live(id) }

func (m *receiptTestMedia) ExtendManagedMedia(id string, _ time.Time) bool {
	return m.renew(id, m.endOnExtend)
}

// renew runs an optional in-call hook and can end the media first, modelling a
// socket Stop that lands after the adapter's earlier active check.
func (m *receiptTestMedia) renew(id string, end bool) bool {
	if during := m.during; during != nil {
		m.during = nil
		during()
	}
	if end && id == m.id {
		m.ended = true
	}
	if !m.live(id) {
		return false
	}
	m.grants++
	return true
}

// Revoking live media that has no joined host reports unconfirmed at once.
func (m *receiptTestMedia) StopManagedMedia(id string) {
	if id == "" || id != m.id {
		return
	}
	if !m.ended {
		select {
		case m.receipt <- false:
		default:
		}
	}
	m.id = ""
}

func newReceiptHandler(t *testing.T, clock *testClock, assignments bool) (*milepostHandler, *receiptTestMedia) {
	t.Helper()
	media := &receiptTestMedia{}
	var h *milepostHandler
	if assignments {
		raw, err := NewMilepostMediaHandlerWithAssignments(testMilepostSecret, media, MilepostScope{
			Destination: destination(), StaffID: operator,
		})
		if err != nil {
			t.Fatal(err)
		}
		h = raw.(*milepostHandler)
		h.now = clock.now
		h.broker = NewBroker(milepostAuthority{now: clock.now}, clock.now)
	} else {
		h = testMilepostHandler(t, clock)
		h.media = media
	}
	t.Cleanup(func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		for _, registered := range h.online {
			h.stop(registered)
		}
	})
	return h, media
}

// receiptFlow drives the same steps as either a staff or an assigned operation.
type receiptFlow struct {
	name     string
	assigned bool
}

var receiptFlows = []receiptFlow{{name: "staff"}, {name: "assigned", assigned: true}}

// start authorizes media and claims its viewer, returning the exact operation
// fields its Stop must present.
func (f receiptFlow) start(t *testing.T, h *milepostHandler, clock *testClock) (map[string]any, string) {
	t.Helper()
	if f.assigned {
		expectAssignment(t, h, "wfh_poll", nil, "registered")
		fields := beginAssignment(t, h, clock.now().Add(time.Hour).Unix())
		session, _ := authorizeAssignment(t, h)
		claimAssignment(t, h, fields, session)
		return fields, session
	}
	expectMilepostState(t, h, "poll", nil, "registered")
	fields := map[string]any{"attempt": startMilepostAttempt(t, h)}
	status, started := callMilepost(t, h, "prove_media", map[string]any{"signature": signMilepostChallenge(t, h, operator)})
	if status != http.StatusOK || !validMilepostSession(started.Session) ||
		started != (milepostResponse{State: "authorized", Session: started.Session, HostKey: "synthetic-host"}) {
		t.Fatal("could not start the synthetic staff media")
	}
	f.expectResponse(t, h, "viewer", fields, milepostResponse{
		State: "authorized", Session: started.Session, ViewerKey: "synthetic-viewer",
	})
	return fields, started.Session
}

func (f receiptFlow) poll(t *testing.T, h http.Handler) {
	t.Helper()
	if f.assigned {
		expectAssignment(t, h, "wfh_poll", nil, "registered")
		return
	}
	expectMilepostState(t, h, "poll", nil, "registered")
}

func (f receiptFlow) expect(t *testing.T, h http.Handler, op string, fields map[string]any, state string) {
	t.Helper()
	f.expectResponse(t, h, op, fields, milepostResponse{State: state})
}

func (f receiptFlow) expectResponse(t *testing.T, h http.Handler, op string, fields map[string]any, want milepostResponse) {
	t.Helper()
	if f.assigned {
		if status, got := callAssignment(t, h, "wfh_"+op, fields); status != http.StatusOK || got != want {
			t.Fatalf("wfh_%s got HTTP %d state %q, want HTTP 200 state %q with exact fields", op, status, got.State, want.State)
		}
		return
	}
	if op == "viewer" {
		withBinding := map[string]any{"binding": testMilepostBinding(1)}
		maps.Copy(withBinding, fields)
		fields = withBinding
	}
	expectMilepost(t, h, op, fields, want)
}

func (f receiptFlow) body(t *testing.T, op string, fields map[string]any) []byte {
	t.Helper()
	request := testMilepostFields(op, fields)
	if f.assigned {
		request = assignmentFields("wfh_"+op, fields)
	}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Errorf("marshal %s: %v", op, err)
	}
	return raw
}

// serve sends one request under ctx and returns its exact response body. It is
// safe to call from a helper goroutine.
func (f receiptFlow) serve(ctx context.Context, t *testing.T, h http.Handler, op string, fields map[string]any) string {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, testMilepostRequest(http.MethodPost, milepostPath, f.body(t, op, fields)).WithContext(ctx))
	if rec.Code != http.StatusOK {
		t.Errorf("%s returned HTTP %d", op, rec.Code)
	}
	return rec.Body.String()
}

func (f receiptFlow) renewalSignature(t *testing.T, h *milepostHandler, session string) string {
	t.Helper()
	if f.assigned {
		return assignmentProof(t, h, RenewDeviceProof, session)
	}
	h.mu.Lock()
	challenge := h.online[destination()].attempt.mediaChallenge
	h.mu.Unlock()
	return hex.EncodeToString(signDeviceProof(t, challenge, 1).Signature)
}

// observeEnd ends the media on its own side, as a host or viewer socket Stop
// does, and lets progress or an already approved renewal observe that first.
func (f receiptFlow) observeEnd(t *testing.T, h *milepostHandler, media *receiptTestMedia, fields map[string]any, session string, renewal bool) {
	t.Helper()
	if !renewal {
		h.mu.Lock()
		media.ended = true
		h.mu.Unlock()
		f.expect(t, h, "progress", fields, "unavailable")
		return
	}
	signature := f.renewalSignature(t, h, session)
	h.mu.Lock()
	media.endOnExtend = true
	h.mu.Unlock()
	f.expect(t, h, "renew_media", map[string]any{"session": session, "signature": signature}, "unavailable")
}

// expectRefused checks that the retired operation regains no access and that
// none of these requests can see or consume a kept receipt.
func (f receiptFlow) expectRefused(t *testing.T, h *milepostHandler, fields map[string]any, session string) {
	t.Helper()
	before := keptReceipt(h)
	f.expect(t, h, "progress", fields, "unavailable")
	f.expect(t, h, "viewer", fields, "unavailable")
	f.expect(t, h, "challenge_media", map[string]any{"session": session}, "unavailable")
	if keptReceipt(h) != before {
		t.Fatal("a refused request changed the kept receipt")
	}
}

func keptReceipt(h *milepostHandler) milepostReceipt {
	h.mu.Lock()
	defer h.mu.Unlock()
	if online := h.online[destination()]; online != nil {
		return online.receipt
	}
	return milepostReceipt{}
}

// expectRetired checks that media, broker grant and attempt were revoked at
// once, and whether only the receipt survived.
func expectRetired(t *testing.T, h *milepostHandler, media *receiptTestMedia, kept bool) {
	t.Helper()
	h.mu.Lock()
	online := h.online[destination()]
	var attempt milepostAttempt
	var receipt milepostReceipt
	if online != nil {
		attempt, receipt = online.attempt, online.receipt
	}
	live := media.id
	h.mu.Unlock()
	h.broker.mu.Lock()
	grants := len(h.broker.sessions)
	h.broker.mu.Unlock()
	if online == nil || live != "" || grants != 0 || attempt.id != ([milepostAttemptBytes]byte{}) ||
		attempt.mediaID != "" || attempt.assignment != nil || attempt.stopReceipt != nil {
		t.Fatal("retirement left media, a broker grant or the attempt in place")
	}
	if (receipt.result != nil) != kept {
		t.Fatalf("receipt kept = %t, want %t", receipt.result != nil, kept)
	}
}

func receiveBody(t *testing.T, results <-chan string) string {
	t.Helper()
	select {
	case body := <-results:
		return body
	case <-time.After(2 * milepostStopWait):
		t.Fatal("a Stop exceeded its bounded receipt wait")
		return ""
	}
}

func TestMilepostStopReceiptSurvivesEndedMediaLoss(t *testing.T) {
	for _, flow := range receiptFlows {
		for _, trigger := range []string{"progress_before_receipt", "progress_after_receipt", "renewal"} {
			t.Run(flow.name+"/"+trigger, func(t *testing.T) {
				clock := &testClock{}
				h, media := newReceiptHandler(t, clock, flow.assigned)
				fields, session := flow.start(t, h, clock)
				h.mu.Lock()
				receipt, grants := media.receipt, media.grants
				if trigger == "progress_after_receipt" {
					media.ended = true
					receipt <- true
				}
				h.mu.Unlock()
				flow.observeEnd(t, h, media, fields, session, trigger == "renewal")
				expectRetired(t, h, media, true)
				flow.expectRefused(t, h, fields, session)
				if trigger != "progress_after_receipt" {
					receipt <- true
				}
				flow.expect(t, h, "stop", fields, "stop_confirmed")
				expectRetired(t, h, media, false)
				flow.expect(t, h, "stop", fields, "unavailable")
				h.mu.Lock()
				extra := media.grants - grants
				h.mu.Unlock()
				if extra != 0 {
					t.Fatal("an ended operation obtained another lease or credential")
				}
			})
		}
	}
}

func TestMilepostStopReceiptNeedsTheExactOperation(t *testing.T) {
	for _, flow := range receiptFlows {
		t.Run(flow.name, func(t *testing.T) {
			clock := &testClock{}
			h, media := newReceiptHandler(t, clock, flow.assigned)
			fields, session := flow.start(t, h, clock)
			h.mu.Lock()
			receipt := media.receipt
			h.mu.Unlock()
			flow.observeEnd(t, h, media, fields, session, false)
			receipt <- true
			changes := []map[string]any{
				{"attempt": strings.Repeat("b2", milepostAttemptBytes)}, {"tenant_id": 2}, {"agent_id": 4},
			}
			if flow.assigned {
				changes = append(changes, map[string]any{"authority": otherAssignmentAuthority},
					map[string]any{"expires_at": fields["expires_at"].(int64) + 1})
			} else {
				changes = append(changes, map[string]any{"user_id": operator + 1}, map[string]any{"role": RoleAdmin},
					map[string]any{"binding": testMilepostBinding(2)})
			}
			for _, change := range changes {
				wrong := maps.Clone(fields)
				maps.Copy(wrong, change)
				flow.expect(t, h, "stop", wrong, "unavailable")
			}
			flow.expectRefused(t, h, fields, session)
			expectRetired(t, h, media, true)
			flow.expect(t, h, "stop", fields, "stop_confirmed")
			flow.expect(t, h, "stop", fields, "unavailable")
		})
	}
}

func TestMilepostStopReceiptCannotPassToAnotherOperation(t *testing.T) {
	for i, first := range receiptFlows {
		second := receiptFlows[1-i]
		t.Run(first.name, func(t *testing.T) {
			clock := &testClock{}
			h, media := newReceiptHandler(t, clock, true)
			fields, session := first.start(t, h, clock)
			h.mu.Lock()
			retired := media.receipt
			h.mu.Unlock()
			first.observeEnd(t, h, media, fields, session, false)
			retired <- true
			cross := map[string]any{"attempt": fields["attempt"]}
			if second.assigned {
				cross["expires_at"] = clock.now().Add(time.Hour).Unix()
			}
			second.expect(t, h, "stop", cross, "unavailable")
			if keptReceipt(h).result == nil {
				t.Fatal("a Stop for the other kind of operation consumed the receipt")
			}
			// A replacement of either kind drops the retired evidence, and each new
			// media operation reports only its own transport's result.
			for _, next := range []receiptFlow{second, first} {
				nextFields, _ := next.start(t, h, clock)
				if keptReceipt(h).result != nil {
					t.Fatal("a replacement attempt kept the retired receipt")
				}
				first.expect(t, h, "stop", fields, "unavailable")
				next.expect(t, h, "stop", nextFields, "stop_unconfirmed")
			}
			if len(retired) != 1 {
				t.Fatal("another operation observed the retired receipt")
			}
		})
	}
}

func TestMilepostStopReceiptCutoffIsFixed(t *testing.T) {
	for _, tc := range []struct {
		flow           receiptFlow
		name           string
		retire, cutoff time.Duration
	}{
		{receiptFlows[0], "stop_wait", 0, milepostStopWait},
		{receiptFlows[0], "authority_deadline", 43 * time.Second, milepostOnlineLifetime},
		{receiptFlows[1], "stop_wait", 0, milepostStopWait},
		{receiptFlows[1], "assignment_deadline", assignmentFreshness - time.Second, assignmentFreshness},
	} {
		t.Run(tc.flow.name+"/"+tc.name, func(t *testing.T) {
			clock := &testClock{}
			h, media := newReceiptHandler(t, clock, tc.flow.assigned)
			start := clock.now()
			cutoff := start.Add(tc.cutoff)
			fields, session := tc.flow.start(t, h, clock)
			h.mu.Lock()
			receipt := media.receipt
			h.mu.Unlock()
			if tc.retire > 20*time.Second {
				// The registration moves past the original authorization deadline.
				clock.advance(20 * time.Second)
				tc.flow.poll(t, h)
			}
			clock.advance(start.Add(tc.retire).Sub(clock.now()))
			tc.flow.observeEnd(t, h, media, fields, session, false)
			if got := keptReceipt(h).until; !got.Equal(cutoff) {
				t.Fatalf("receipt cutoff %s after start, want %s", got.Sub(start), tc.cutoff)
			}
			receipt <- true
			clock.advance(cutoff.Sub(clock.now()) / 2)
			tc.flow.poll(t, h)
			tc.flow.expect(t, h, "progress", fields, "unavailable")
			if got := keptReceipt(h).until; !got.Equal(cutoff) {
				t.Fatal("poll or progress moved the receipt cutoff")
			}
			clock.advance(cutoff.Sub(clock.now()))
			tc.flow.expect(t, h, "stop", fields, "unavailable")
			if keptReceipt(h).result != nil || len(receipt) != 1 {
				t.Fatal("an expired receipt was kept or observed")
			}
		})
	}
}

func TestMilepostStopReceiptIsClearedAndNeverCachedOnFailure(t *testing.T) {
	scenarios := []string{
		"supersession", "canceled_then_late", "missing", "false", "old_timer",
		"canceled_progress", "canceled_renewal", "expired_authority", "stop_first",
	}
	for _, flow := range receiptFlows {
		for _, scenario := range scenarios {
			if scenario == "old_timer" && !flow.assigned {
				continue
			}
			t.Run(flow.name+"/"+scenario, func(t *testing.T) {
				clock := &testClock{}
				h, media := newReceiptHandler(t, clock, flow.assigned)
				fields, session := flow.start(t, h, clock)
				h.mu.Lock()
				receipt := media.receipt
				online := h.online[destination()]
				oldAssignment := online.attempt.assignment
				h.mu.Unlock()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				switch scenario {
				case "canceled_progress":
					h.mu.Lock()
					media.ended, media.during = true, cancel
					h.mu.Unlock()
					if got := flow.serve(ctx, t, h, "progress", fields); got != unavailableBody {
						t.Fatalf("progress canceled during refresh returned %q", got)
					}
					expectRetired(t, h, media, false)
				case "canceled_renewal":
					signature := flow.renewalSignature(t, h, session)
					h.mu.Lock()
					media.endOnExtend, media.during = true, cancel
					h.mu.Unlock()
					renewal := map[string]any{"session": session, "signature": signature}
					if got := flow.serve(ctx, t, h, "renew_media", renewal); got != unavailableBody {
						t.Fatalf("renewal canceled during extension returned %q", got)
					}
					expectRetired(t, h, media, false)
				case "expired_authority":
					h.mu.Lock()
					media.ended = true
					h.mu.Unlock()
					if flow.assigned {
						clock.advance(assignmentFreshness)
					} else {
						clock.advance(milepostOnlineLifetime)
					}
					flow.expect(t, h, "progress", fields, "unavailable")
					if keptReceipt(h).result != nil {
						t.Fatal("expired authority kept a receipt")
					}
				case "stop_first":
					h.mu.Lock()
					media.ended = true
					h.mu.Unlock()
					receipt <- true
					flow.expect(t, h, "stop", fields, "stop_confirmed")
					flow.expect(t, h, "progress", fields, "unavailable")
					if keptReceipt(h).result != nil {
						t.Fatal("an explicit Stop left a receipt behind")
					}
				default:
					flow.observeEnd(t, h, media, fields, session, false)
					expectRetired(t, h, media, true)
				}

				switch scenario {
				case "supersession":
					receipt <- true
					if flow.assigned {
						expectAssignment(t, h, "wfh_poll", map[string]any{"generation": 8}, "unavailable")
					} else {
						expectMilepostState(t, h, "poll", map[string]any{"generation": 8}, "unavailable")
					}
					if keptReceipt(h).result != nil {
						t.Fatal("supersession kept the receipt")
					}
				case "canceled_then_late":
					cancel()
					if got := flow.serve(ctx, t, h, "stop", fields); got != unconfirmedBody {
						t.Fatalf("canceled Stop returned %q", got)
					}
					receipt <- true
				case "missing":
					request, ok := parseMilepostRequest(flow.body(t, "stop", fields), true, flow.assigned)
					response, result := h.applyLocked(t.Context(), request)
					if !ok || response != (milepostResponse{State: "stop_unconfirmed"}) || result != receipt || len(receipt) != 0 {
						t.Fatal("the claimant did not get exactly the media's own pending receipt")
					}
				case "false":
					receipt <- false
					flow.expect(t, h, "stop", fields, "stop_unconfirmed")
				case "old_timer":
					receipt <- true
					// The retired attempt's queued timer must not disturb newer state.
					h.expireAssignment(online, oldAssignment)
					flow.expect(t, h, "stop", fields, "stop_confirmed")
				default:
					select {
					case receipt <- true:
					default:
					}
				}
				flow.expect(t, h, "stop", fields, "unavailable")
			})
		}
	}
}

func TestMilepostStopReceiptHasExactlyOneClaim(t *testing.T) {
	for _, flow := range receiptFlows {
		t.Run(flow.name, func(t *testing.T) {
			clock := &testClock{}
			h, media := newReceiptHandler(t, clock, flow.assigned)
			fields, session := flow.start(t, h, clock)
			h.mu.Lock()
			receipt := media.receipt
			h.mu.Unlock()
			flow.observeEnd(t, h, media, fields, session, false)
			const stops = 4
			begin, results := make(chan struct{}), make(chan string, stops)
			for range stops {
				go func() {
					<-begin
					results <- flow.serve(t.Context(), t, h, "stop", fields)
				}()
			}
			close(begin)
			for range stops - 1 {
				if got := receiveBody(t, results); got != unavailableBody {
					t.Fatalf("a concurrent Stop returned %q before the host receipt", got)
				}
			}
			// The one claimant is now waiting outside the registration lock.
			expectMilepost(t, h, "status", nil, milepostResponse{State: "ready", Binding: testMilepostBinding(1)})
			flow.poll(t, h)
			receipt <- true
			if got := receiveBody(t, results); got != confirmedBody {
				t.Fatalf("the single claimant returned %q", got)
			}
			flow.expect(t, h, "stop", fields, "unavailable")
		})
	}
}
