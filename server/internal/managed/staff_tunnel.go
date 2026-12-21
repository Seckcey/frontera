package managed

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/Seckcey/frontera/server/internal/tunnel"
)

const (
	staffTunnelSweepInterval   = 100 * time.Millisecond
	staffTunnelReceiptLifetime = 15 * time.Second
)

type staffTunnelAttemptPhase uint8

const (
	attemptPhaseConnecting staffTunnelAttemptPhase = iota + 1
	attemptPhaseLaunch
	attemptPhaseProving
	attemptPhaseCreatingSession
	attemptPhaseRegisterHost
	attemptPhaseRegisteringHost
	attemptPhaseHostRegistered
	attemptPhaseClaimingViewer
	attemptPhaseConnected
)

// StaffTunnelConfig configures a single-scope v2 staff remote-support control gateway.
type StaffTunnelConfig struct {
	slots            chan struct{} // shared only by the dynamic fleet
	Secret           string
	Scope            MilepostScope
	Authority        *tunnel.Authority
	Relay            *tunnel.Relay
	ViewerOrigin     string
	HostOrigin       string
	HostSocketTarget string
}

type staffTunnelOnline struct {
	staffTunnelAdmission
	expiresAt    time.Time
	superseded   bool
	awaitingPoll bool
	hinted       bool                     // Last poll opted into wake hints.
	fastUntil    time.Time                // Agent polls each second after a positive hint.
	prepareUntil time.Time                // Keep polling while the viewer loads.
	demandUntil  time.Time                // A status request lives only on this fleet lease.
	report       staffTunnelConsoleReport // Only of a console registration.
}

type staffTunnelOutcome struct {
	sess      *tunnel.Session
	done      chan struct{}
	mu        sync.Mutex
	resolved  bool
	confirmed bool
}

func newStaffTunnelOutcome(sess *tunnel.Session) *staffTunnelOutcome {
	return &staffTunnelOutcome{
		sess: sess,
		done: make(chan struct{}),
	}
}

func (o *staffTunnelOutcome) finish(confirmed bool) {
	o.mu.Lock()
	if !o.resolved {
		o.resolved = true
		o.confirmed = confirmed
		close(o.done)
	}
	o.mu.Unlock()
}

func (o *staffTunnelOutcome) isResolved() bool {
	o.mu.Lock()
	resolved := o.resolved
	o.mu.Unlock()
	return resolved
}

func (o *staffTunnelOutcome) isConfirmed() bool {
	o.mu.Lock()
	confirmed := o.resolved && o.confirmed
	o.mu.Unlock()
	return confirmed
}

type staffTunnelAttempt struct {
	fleet             bool
	id                [milepostAttemptBytes]byte
	actor             StaffID
	role              Role
	enrollment        Enrollment
	phase             staffTunnelAttemptPhase
	cancelled         bool
	renewing          bool
	ticket            LaunchTicket
	scope             staffTunnelScope
	reg               *staffTunnelRegistration
	sess              *tunnel.Session
	outcome           *staffTunnelOutcome
	sessionID         string
	grantExpiry       time.Time
	renewalChallenge  DeviceChallenge
	payload           tunnel.Payload
	candidate         [staffTunnelKeyBytes]byte
	admissionRevision uint64 // The number that it was asked for under.
	heard             bool   // Console: the PC has named this one as the one it starts.
	begun             bool   // Console: the PC has said that this one runs. Until then it can be taken back.
}

func (a *staffTunnelAttempt) matchesIdentity(req staffTunnelRequest) bool {
	return a != nil && a.id == req.attempt && a.actor == req.actor && a.role == req.role &&
		a.enrollment.Destination == req.enrollment.Destination &&
		a.enrollment.DeviceKeyHash == req.enrollment.DeviceKeyHash &&
		(a.payload == req.payload || req.op == "stop")
}

func (a *staffTunnelAttempt) hostRegistered() bool {
	return a.phase == attemptPhaseHostRegistered ||
		a.phase == attemptPhaseClaimingViewer ||
		a.phase == attemptPhaseConnected
}

type staffTunnelReceipt struct {
	attempt         [milepostAttemptBytes]byte
	actor           StaffID
	role            Role
	enrollment      Enrollment
	sid             [sessionIDBytes]byte
	preSession      bool
	creatingSession bool
	outcome         *staffTunnelOutcome
	until           time.Time
}

type staffTunnelRetireWork struct {
	stopBroker bool
	reg        *staffTunnelRegistration
	sess       *tunnel.Session
	now        time.Time
}

// StaffTunnelHandler serves the private authenticated POST /v2/milepost control plane
// for one pinned staff user and destination.
type StaffTunnelHandler struct {
	slots              chan struct{}
	wake               *fleetWake
	httpHandler        http.Handler
	scope              MilepostScope
	authorityKey       [ed25519.PublicKeySize]byte
	authorityPubB64    string
	relay              *tunnel.Relay
	viewerOrigin       string
	hostOrigin         string
	hostSocketTarget   string
	viewerSocketTarget string
	now                func() time.Time
	mono               func() time.Duration
	broker             *Broker
	connectBroker      func(context.Context, StaffID, Destination) (LaunchTicket, Audit)
	createSession      func(tunnel.SessionConfig, time.Time) (*tunnel.Session, error)

	sweepStop        chan struct{}
	shutdownDone     chan struct{}
	shutdownWaitDone chan struct{}
	sweepWG          sync.WaitGroup
	outcomeWG        sync.WaitGroup
	inFlightReceipts sync.WaitGroup

	mu               sync.Mutex
	closed           bool
	online           *staffTunnelOnline
	lockedGeneration uint64
	lockedUntil      time.Time
	pendingLease     *staffTunnelPendingLease
	retiredLease     staffTunnelAdmission
	pendingOutcomes  int
	attempt          *staffTunnelAttempt
	receipt          *staffTunnelReceipt
	reservations     int
	destinationIdle  chan struct{}
}

// NewStaffTunnelHandler validates cfg and creates a dedicated single-scope v2 gateway handler.
func NewStaffTunnelHandler(cfg StaffTunnelConfig) (*StaffTunnelHandler, error) {
	return newStaffTunnelHandler(cfg, time.Now, nil)
}

func newStaffTunnelHandler(
	cfg StaffTunnelConfig,
	clock func() time.Time,
	mono func() time.Duration,
) (*StaffTunnelHandler, error) {
	if clock == nil {
		return nil, errors.New("staff tunnel clock is required")
	}
	if !cfg.Scope.Destination.valid() || cfg.Scope.StaffID <= 0 {
		return nil, errInvalidStaffTunnelScope
	}
	if cfg.Authority == nil {
		return nil, errors.New("staff tunnel authority is required")
	}
	pub := cfg.Authority.PublicKey()
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid staff tunnel authority key")
	}
	var authorityKey [ed25519.PublicKeySize]byte
	copy(authorityKey[:], pub)
	if authorityKey == ([ed25519.PublicKeySize]byte{}) {
		return nil, errors.New("invalid staff tunnel authority key")
	}
	if cfg.Relay == nil {
		return nil, errors.New("staff tunnel relay is required")
	}
	if !validStaffTunnelOrigins(cfg.ViewerOrigin, cfg.HostOrigin, cfg.HostSocketTarget) {
		return nil, errInvalidStaffTunnelOrigin
	}
	viewerAuth, _, _, _, ok := parseCanonicalAuthorityEndpoint(cfg.ViewerOrigin, "https")
	if !ok {
		return nil, errInvalidStaffTunnelOrigin
	}
	viewerSocketTarget := "wss://" + viewerAuth
	if !validStaffTunnelHostSocketTarget(viewerSocketTarget) {
		return nil, errInvalidStaffTunnelOrigin
	}

	// A launch precedes the registration and session. Advance the broker and
	// registration issuer together, including across backwards wall steps.
	if mono == nil {
		start := time.Now()
		mono = func() time.Duration { return time.Since(start) }
	}
	clock = advancingClock(clock, mono)
	h := &StaffTunnelHandler{
		scope:              cfg.Scope,
		slots:              cfg.slots,
		authorityKey:       authorityKey,
		authorityPubB64:    base64.RawURLEncoding.EncodeToString(authorityKey[:]),
		relay:              cfg.Relay,
		viewerOrigin:       cfg.ViewerOrigin,
		hostOrigin:         cfg.HostOrigin,
		hostSocketTarget:   cfg.HostSocketTarget,
		viewerSocketTarget: viewerSocketTarget,
		now:                clock,
		mono:               mono,
		broker:             NewBroker(milepostAuthority{now: clock}, clock),
		createSession:      cfg.Authority.NewSession,
		sweepStop:          make(chan struct{}),
		shutdownDone:       make(chan struct{}),
		shutdownWaitDone:   make(chan struct{}),
	}
	h.connectBroker = h.broker.Connect
	httpHandler, err := staffTunnelHTTP(cfg.Secret, h.apply)
	if err != nil {
		return nil, err
	}
	h.httpHandler = httpHandler
	if h.slots == nil {
		h.sweepWG.Add(1)
		go h.sweepLoop()
	}
	return h, nil
}

// ServeHTTP handles exact private authenticated POST /v2/milepost requests.
func (h *StaffTunnelHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.httpHandler.ServeHTTP(w, r)
}

// Shutdown closes admission, invalidates active state and initiates Session.Stop,
// waits within ctx for bounded in-flight stop receipts, and terminates the background sweep.
// The caller retains ownership of Relay.Close.
func (h *StaffTunnelHandler) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		select {
		case <-h.shutdownWaitDone:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	h.closed = true
	h.closeWakeLocked()
	now := h.now()
	h.online = nil
	h.pendingLease = nil
	h.retiredLease = staffTunnelAdmission{}
	work := h.detachAttemptLocked(now, false)
	destinationIdle := h.destinationIdle
	var pendingOutcome *staffTunnelOutcome
	if h.receipt != nil && h.receipt.outcome != nil {
		pendingOutcome = h.receipt.outcome
	}
	h.receipt = nil
	h.mu.Unlock()

	close(h.sweepStop)
	h.sweepWG.Wait()

	h.runRetireWork(work)
	if pendingOutcome != nil {
		_, _ = pendingOutcome.sess.Stop(h.now())
		if st := pendingOutcome.sess.Status(h.now()); st.State == tunnel.StateStopped || st.State == tunnel.StateExpired {
			pendingOutcome.finish(st.State == tunnel.StateStopped && st.StopConfirmed)
		}
	}

	waitDone := make(chan struct{})
	go func() {
		h.outcomeWG.Wait()
		h.inFlightReceipts.Wait()
		close(waitDone)
	}()

	waitCtx, cancel := context.WithTimeout(ctx, milepostStopWait)
	defer cancel()
	if destinationIdle != nil {
		select {
		case <-destinationIdle:
		case <-waitCtx.Done():
		}
	}

	var shutdownErr error
	select {
	case <-waitDone:
		if destinationIdle != nil {
			select {
			case <-destinationIdle:
			default:
				shutdownErr = ctx.Err()
			}
		}
	default:
		select {
		case <-waitDone:
		case <-waitCtx.Done():
			if ctx.Err() != nil {
				shutdownErr = ctx.Err()
			} else if pendingOutcome != nil {
				if st := pendingOutcome.sess.Status(h.now()); st.State == tunnel.StateStopped || st.State == tunnel.StateExpired {
					pendingOutcome.finish(st.State == tunnel.StateStopped && st.StopConfirmed)
				}
			}
		}
	}

	close(h.shutdownDone)
	<-waitDone
	close(h.shutdownWaitDone)
	return shutdownErr
}

func (h *StaffTunnelHandler) sweepLoop() {
	defer h.sweepWG.Done()
	ticker := time.NewTicker(staffTunnelSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-h.sweepStop:
			return
		case <-ticker.C:
			h.syncAndExpire()
		}
	}
}

func (h *StaffTunnelHandler) syncAndExpire() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	now := h.now()
	work := h.expireTimestampsLocked(now)
	var (
		checkAttempt *staffTunnelAttempt
		checkSess    *tunnel.Session
		checkSID     [sessionIDBytes]byte
		checkHostReg bool
		checkOutcome *staffTunnelOutcome
	)
	if h.attempt != nil && h.attempt.sess != nil {
		checkAttempt = h.attempt
		checkSess = h.attempt.sess
		checkSID = h.attempt.scope.rawSessionID()
		checkHostReg = h.attempt.hostRegistered()
	}
	if h.receipt != nil && h.receipt.outcome != nil {
		checkOutcome = h.receipt.outcome
	}
	h.mu.Unlock()

	h.runRetireWork(work)

	if checkOutcome != nil && !checkOutcome.isResolved() {
		if st := checkOutcome.sess.Status(h.now()); st.State == tunnel.StateStopped || st.State == tunnel.StateExpired {
			checkOutcome.finish(st.State == tunnel.StateStopped && st.StopConfirmed)
		}
	}
	if checkAttempt != nil && checkSess != nil {
		st := checkSess.Status(h.now())
		if st.State == tunnel.StateStopped || st.State == tunnel.StateExpired {
			checkAttempt.outcome.finish(st.State == tunnel.StateStopped && st.StopConfirmed)
		}
		ended := st.State != tunnel.StateJoining && st.State != tunnel.StateActive
		if !ended && checkHostReg && h.relay.Lookup(checkSID) != checkSess {
			ended = true
		}
		if ended {
			h.mu.Lock()
			var endedWork staffTunnelRetireWork
			if !h.closed && h.attempt == checkAttempt {
				endedWork = h.detachAttemptLocked(h.now(), false)
			}
			h.mu.Unlock()
			h.runRetireWork(endedWork)
		}
	}
}

func (h *StaffTunnelHandler) expireTimestampsLocked(now time.Time) staffTunnelRetireWork {
	if h.receipt != nil && !now.Before(h.receipt.until) {
		h.receipt = nil
	}
	if h.pendingLease != nil && !now.Before(h.pendingLease.until) {
		h.retiredLease = h.pendingLease.staffTunnelAdmission
		h.pendingLease = nil
	}
	if h.online != nil && !now.Before(h.online.expiresAt) {
		h.closeWakeLocked()
		h.retiredLease = h.online.staffTunnelAdmission
		h.online = nil
		return h.detachAttemptLocked(now, true)
	}
	cur := h.attempt
	if cur == nil {
		return staffTunnelRetireWork{}
	}
	switch {
	case cur.phase == attemptPhaseLaunch && !now.Before(cur.ticket.ExpiresAt):
		return h.detachAttemptLocked(now, false)
	case cur.phase == attemptPhaseProving && !cur.ticket.ExpiresAt.IsZero() && !now.Before(cur.ticket.ExpiresAt):
		return h.detachAttemptLocked(now, false)
	case (cur.phase == attemptPhaseCreatingSession || cur.phase == attemptPhaseRegisterHost) && cur.reg != nil && !now.Before(time.UnixMilli(cur.reg.registerByMillis())):
		return h.detachAttemptLocked(now, false)
	case !cur.grantExpiry.IsZero() && !now.Before(cur.grantExpiry):
		return h.detachAttemptLocked(now, false)
	default:
		return staffTunnelRetireWork{}
	}
}

func (h *StaffTunnelHandler) detachAttemptLocked(now time.Time, preservePreSession bool) staffTunnelRetireWork {
	cur := h.attempt
	if cur == nil {
		return staffTunnelRetireWork{}
	}
	h.attempt = nil
	if h.slots != nil {
		<-h.slots
	}
	cur.cancelled = true
	h.voidConsoleReportLocked(cur)
	if cur.outcome != nil || cur.phase == attemptPhaseCreatingSession {
		h.receipt = &staffTunnelReceipt{
			attempt:         cur.id,
			actor:           cur.actor,
			role:            cur.role,
			enrollment:      cur.enrollment,
			sid:             cur.scope.rawSessionID(),
			creatingSession: cur.phase == attemptPhaseCreatingSession,
			outcome:         cur.outcome,
			until:           now.Add(staffTunnelReceiptLifetime),
		}
	} else if preservePreSession && cur.phase == attemptPhaseLaunch && now.Before(cur.ticket.ExpiresAt) {
		until := earlier(cur.ticket.ExpiresAt, now.Add(staffTunnelReceiptLifetime))
		if now.Before(until) {
			h.receipt = &staffTunnelReceipt{
				attempt:    cur.id,
				actor:      cur.actor,
				role:       cur.role,
				enrollment: cur.enrollment,
				preSession: true,
				until:      until,
			}
		}
	}
	h.reserveDestinationLocked()
	return staffTunnelRetireWork{
		stopBroker: true,
		reg:        cur.reg,
		sess:       cur.sess,
		now:        now,
	}
}

// A reservation keeps destination-wide broker cleanup from affecting a replacement.
func (h *StaffTunnelHandler) reserveDestinationLocked() {
	if h.reservations == 0 {
		h.destinationIdle = make(chan struct{})
	}
	h.reservations++
}

func (h *StaffTunnelHandler) releaseDestination() {
	h.mu.Lock()
	h.reservations--
	if h.reservations == 0 {
		close(h.destinationIdle)
		h.destinationIdle = nil
	}
	h.mu.Unlock()
}

func (h *StaffTunnelHandler) runRetireWork(work staffTunnelRetireWork) {
	if work.reg != nil {
		work.reg.invalidate()
	}
	if work.sess != nil {
		_, _ = work.sess.Stop(work.now)
	}
	if work.stopBroker {
		h.broker.Stop(h.scope.Destination)
		h.releaseDestination()
	}
}

func (h *StaffTunnelHandler) retireSpecificAttempt(target *staffTunnelAttempt) {
	h.mu.Lock()
	var work staffTunnelRetireWork
	if h.attempt == target {
		work = h.detachAttemptLocked(h.now(), false)
	}
	h.mu.Unlock()
	h.runRetireWork(work)
}

func (h *StaffTunnelHandler) startOutcomeReaderLocked(outcome *staffTunnelOutcome) {
	h.pendingOutcomes++
	h.outcomeWG.Add(1)
	go func() {
		defer h.outcomeWG.Done()
		defer func() {
			h.mu.Lock()
			h.pendingOutcomes--
			h.mu.Unlock()
		}()
		select {
		case confirmed, ok := <-outcome.sess.Result():
			st := outcome.sess.Status(h.now())
			outcome.finish(ok && confirmed && st.State == tunnel.StateStopped && st.StopConfirmed)
		case <-h.shutdownDone:
		}
	}()
}

func advancingClock(wall func() time.Time, mono func() time.Duration) func() time.Time {
	var mu sync.Mutex
	var high time.Time
	var last time.Duration
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		now, tick := wall().Round(0), mono()
		if !high.IsZero() {
			high = high.Add(max(0, tick-last))
		}
		if now.After(high) {
			high = now
		}
		last = tick
		return high
	}
}

func (h *StaffTunnelHandler) newRegistration(
	scope staffTunnelScope,
	onlineExpiry, grantExpiry, issuedAt time.Time,
) (*staffTunnelRegistration, error) {
	if h.mono != nil {
		return newStaffTunnelRegistrationWithClocks(scope, onlineExpiry, grantExpiry, issuedAt, h.now, h.mono)
	}
	return newStaffTunnelRegistration(scope, onlineExpiry, grantExpiry, issuedAt)
}

func (h *StaffTunnelHandler) apply(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
	if ctx == nil {
		ctx = context.Background()
	}
	resp := h.dispatch(ctx, req)
	clean := h.sanitizeResponse(req, resp)
	if clean.State == "launch" {
		clean.issuerMs = h.now().UnixMilli()
	} else if req.op == "viewer" && clean.State == "connected" {
		clean.issuerMs = resp.issuerMs
	}
	return clean
}

func (h *StaffTunnelHandler) dispatch(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
	unavailable := staffTunnelResponse{State: staffTunnelUnavailableState}
	if req.op != "stop" && ctx.Err() != nil {
		return unavailable
	}
	if (req.fleet && h.slots == nil) || req.enrollment.Destination != h.scope.Destination ||
		(!staffTunnelLeaseDeviceOp(req.op) && (req.actor <= 0 || (h.slots == nil && req.actor != h.scope.StaffID))) {
		return unavailable
	}

	h.syncAndExpire()

	switch req.op {
	case "console_locked":
		return h.applyConsoleLocked(ctx, req)
	case "poll":
		return h.applyPoll(ctx, req)
	case "registration_open":
		return h.applyRegistrationOpen(ctx, req)
	case "registration_status":
		return h.applyRegistrationStatus(ctx, req)
	case "status":
		h.wakeForStatus(ctx, req)
		return h.applyStatus(req)
	case "connect":
		return h.applyConnect(ctx, req)
	case "prove":
		return h.applyProve(ctx, req)
	case "register_host":
		return h.applyRegisterHost(ctx, req)
	case "progress":
		return h.applyProgress(ctx, req)
	case "viewer":
		return h.applyViewer(ctx, req)
	case "challenge_media":
		return h.applyChallengeMedia(ctx, req)
	case "renew_media":
		return h.applyRenewMedia(ctx, req)
	case "stop":
		return h.applyStop(ctx, req)
	default:
		return unavailable
	}
}

func (h *StaffTunnelHandler) checkOnlineGenerationLocked(now time.Time, gen uint64) (ok bool, work staffTunnelRetireWork) {
	if h.online == nil || h.online.superseded {
		return false, staffTunnelRetireWork{}
	}
	if gen != h.online.enrollment.Generation {
		h.online.superseded = true
		return false, h.detachAttemptLocked(now, false)
	}
	return true, staffTunnelRetireWork{}
}

// This advisory can suspend availability, never grant it. It does not renew or
// retire leases, acknowledge Stop, or change the lifetime of an active grant.
const consoleLockLifetime = 15 * time.Second

func (h *StaffTunnelHandler) applyConsoleLocked(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
	h.mu.Lock()
	if h.closed || ctx.Err() != nil || req.enrollment.Generation == 0 {
		h.mu.Unlock()
		return staffTunnelResponse{State: staffTunnelUnavailableState}
	}
	now := h.now()
	h.lockedGeneration = req.enrollment.Generation
	h.lockedUntil = now.Add(consoleLockLifetime)
	var work staffTunnelRetireWork
	if h.online != nil && !h.online.payload.Console() && h.online.enrollment.Generation == req.enrollment.Generation {
		h.online.awaitingPoll = true
		// A launch requested for the old desktop must not outlive the lock.
		// Connected sessions retain their ordinary signed cleanup and receipt path.
		if cur := h.attempt; cur != nil && cur.enrollment == h.online.enrollment && cur.phase != attemptPhaseConnected {
			work = h.detachAttemptLocked(now, true)
		}
	}
	h.mu.Unlock()
	h.runRetireWork(work)
	return staffTunnelResponse{State: "locked"}
}

func (h *StaffTunnelHandler) consoleLocked(now time.Time, generation uint64) bool {
	// A console registration says for itself what may begin, and better. An old report never holds it up.
	return h.lockedGeneration == generation && now.Before(h.lockedUntil) && (h.online == nil || !h.online.payload.Console())
}

func (h *StaffTunnelHandler) applyPoll(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
	unavailable := staffTunnelResponse{State: staffTunnelUnavailableState}
	h.mu.Lock()
	if h.closed || ctx.Err() != nil {
		h.mu.Unlock()
		return unavailable
	}
	now := h.now()
	work := h.expireTimestampsLocked(now)
	if h.online == nil {
		if h.pendingLease == nil || !h.pendingLease.matches(req.enrollment, req.lease) || h.pendingLease.payload != req.payload || h.registrationSettlingLocked() {
			h.mu.Unlock()
			h.runRetireWork(work)
			return unavailable
		}
		h.online = &staffTunnelOnline{
			staffTunnelAdmission: h.pendingLease.staffTunnelAdmission,
			expiresAt:            now.Add(h.pendingLease.onlineLifetime()),
			awaitingPoll:         !req.payload.Console() && h.consoleLocked(now, req.enrollment.Generation),
		}
		h.pendingLease = nil
		resp := h.registeredLocked(req, now)
		if req.payload.Console() {
			_, _ = h.acceptConsoleReportLocked(now, req)
		}
		h.mu.Unlock()
		h.runRetireWork(work)
		return resp
	}
	if h.online.superseded || !h.online.matches(req.enrollment, req.lease) || h.online.payload != req.payload {
		h.mu.Unlock()
		h.runRetireWork(work)
		return unavailable
	}
	var ended staffTunnelRetireWork
	if req.payload.Console() {
		var inOrder bool
		if ended, inOrder = h.acceptConsoleReportLocked(now, req); !inOrder {
			h.mu.Unlock()
			h.runRetireWork(work)
			return unavailable
		}
	}
	h.online.expiresAt = now.Add(h.online.onlineLifetime())
	h.signalReportLocked()
	resp := h.registeredLocked(req, now)
	h.online.awaitingPoll = h.consoleLocked(now, req.enrollment.Generation)
	cur := h.attempt
	if !h.online.awaitingPoll && cur != nil && cur.phase == attemptPhaseLaunch &&
		cur.enrollment == h.online.enrollment && now.Before(cur.ticket.ExpiresAt) {
		resp := staffTunnelResponse{
			State:     "launch",
			Attempt:   hex.EncodeToString(cur.id[:]),
			StaffID:   cur.actor,
			Role:      cur.role,
			Challenge: hex.EncodeToString(cur.ticket.Challenge.SigningBytes()),
		}
		if req.payload.Console() {
			resp.Payload, resp.AdmissionRevision, resp.ReportSeq = req.payload, req.admissionRevision, req.reportSeq
		}
		h.mu.Unlock()
		h.runRetireWork(work)
		return resp
	}
	h.mu.Unlock()
	h.runRetireWork(work)
	h.runRetireWork(ended)
	return resp
}

// Only an in-order, authenticated poll answers demand. Old bridges require
// the original exact field set, even on a fleet registration.
func (h *StaffTunnelHandler) registeredLocked(req staffTunnelRequest, now time.Time) staffTunnelResponse {
	resp := staffTunnelResponse{State: "registered"}
	h.online.hinted = h.online.fleet && req.wakeHint
	if h.online.hinted {
		pending := h.attempt == nil && (now.Before(h.online.demandUntil) || now.Before(h.online.prepareUntil))
		if pending {
			h.online.fastUntil = now.Add(3 * time.Second)
		}
		resp.WakePending = &pending
	}
	h.online.demandUntil = time.Time{}
	if req.payload.Console() {
		resp.Payload, resp.AdmissionRevision, resp.ReportSeq = req.payload, req.admissionRevision, req.reportSeq
	}
	return resp
}

func (h *StaffTunnelHandler) applyStatus(req staffTunnelRequest) staffTunnelResponse {
	unavailable := staffTunnelResponse{State: staffTunnelUnavailableState}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return unavailable
	}
	now := h.now()
	work := h.expireTimestampsLocked(now)
	if h.consoleLocked(now, req.enrollment.Generation) {
		h.mu.Unlock()
		h.runRetireWork(work)
		return staffTunnelResponse{State: "locked"}
	}
	if h.online == nil || (h.online.awaitingPoll && h.online.enrollment.Generation == req.enrollment.Generation) {
		h.mu.Unlock()
		h.runRetireWork(work)
		return staffTunnelResponse{State: "waiting"}
	}
	genOK, genWork := h.checkOnlineGenerationLocked(now, req.enrollment.Generation)
	if !genOK {
		h.mu.Unlock()
		h.runRetireWork(work)
		h.runRetireWork(genWork)
		return unavailable
	}
	if h.online.payload.Console() {
		resp := h.consoleStatusLocked(now)
		// Even a fresh idle report may be the last one for a minute. A status
		// request has asked for fast polls. Wait for the PC to answer it.
		if h.online.hinted && resp.State == "ready" {
			if !now.Before(h.online.fastUntil) {
				resp.State, resp.ConsoleState, resp.Binding = "waiting", staffTunnelConsoleChecking, ""
			} else if req.prepare {
				// Check and Open cover the 60 s prepared record plus transit.
				h.online.prepareUntil = now.Add(65 * time.Second)
			}
		}
		h.mu.Unlock()
		h.runRetireWork(work)
		return resp
	}
	bindingHex := hex.EncodeToString(h.online.enrollment.DeviceKeyHash[:])
	h.mu.Unlock()
	h.runRetireWork(work)
	return staffTunnelResponse{
		State:   "ready",
		Binding: bindingHex,
	}
}

func (h *StaffTunnelHandler) applyConnect(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
	unavailable := staffTunnelResponse{State: staffTunnelUnavailableState}
	var attemptID [milepostAttemptBytes]byte
	if _, err := rand.Read(attemptID[:]); err != nil || attemptID == ([milepostAttemptBytes]byte{}) {
		return unavailable
	}

	for {
		h.mu.Lock()
		if h.closed || ctx.Err() != nil {
			h.mu.Unlock()
			return unavailable
		}
		now := h.now()
		work := h.expireTimestampsLocked(now)
		if work.stopBroker {
			h.mu.Unlock()
			h.runRetireWork(work)
			continue
		}
		genOK, genWork := h.checkOnlineGenerationLocked(now, req.enrollment.Generation)
		if !genOK {
			h.mu.Unlock()
			h.runRetireWork(genWork)
			return unavailable
		}
		if (!h.online.fleet && req.actor != h.scope.StaffID) ||
			req.enrollment != h.online.enrollment || h.attempt != nil || h.online.awaitingPoll ||
			h.consoleLocked(now, req.enrollment.Generation) || h.online.payload != req.payload {
			h.mu.Unlock()
			return unavailable
		}
		if req.payload.Console() { // Exactly what Milepost has shown, or nothing. Nobody waits for an earlier session to end.
			if _, ready := h.consoleStateLocked(now); !ready || h.online.report.revision != req.admissionRevision {
				h.mu.Unlock()
				return unavailable
			}
		}
		if h.destinationIdle != nil {
			waitCh := h.destinationIdle
			h.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return unavailable
			case <-h.shutdownDone:
				return unavailable
			}
		}
		pending := &staffTunnelAttempt{
			fleet:      h.online.fleet,
			id:         attemptID,
			actor:      req.actor,
			role:       req.role,
			enrollment: req.enrollment,
			phase:      attemptPhaseConnecting,
			payload:    req.payload,
			candidate:  h.online.candidate,

			admissionRevision: req.admissionRevision,
		}
		if h.slots != nil {
			select {
			case h.slots <- struct{}{}:
			default:
				h.mu.Unlock()
				return unavailable
			}
		}
		h.attempt = pending
		h.reserveDestinationLocked()
		h.mu.Unlock()
		defer h.releaseDestination()

		accessCtx := context.WithValue(ctx, milepostAccessKey{}, req.milepostAccess)
		ticket, audit := h.connectBroker(accessCtx, req.actor, h.scope.Destination)

		h.mu.Lock()
		now = h.now()
		if h.closed || ctx.Err() != nil || h.attempt != pending || pending.cancelled ||
			h.online == nil || h.online.superseded || h.online.enrollment != req.enrollment ||
			h.online.awaitingPoll || h.consoleLocked(now, req.enrollment.Generation) ||
			!now.Before(h.online.expiresAt) || audit.Outcome != Allowed || !now.Before(ticket.ExpiresAt) ||
			h.online.payload != pending.payload || (pending.payload.Console() && !h.online.report.fresh(now)) {
			if h.attempt == pending {
				h.attempt = nil
				if h.slots != nil {
					<-h.slots
				}
				pending.cancelled = true
				h.voidConsoleReportLocked(pending)
			}
			h.mu.Unlock()
			if audit.Outcome == Allowed || ticket.Token != "" {
				h.broker.Stop(h.scope.Destination)
			}
			return unavailable
		}
		pending.ticket = ticket
		pending.phase = attemptPhaseLaunch
		if pending.fleet {
			h.online.prepareUntil = time.Time{}
			h.online.fastUntil = time.Time{}
			h.wake.requestLocked()
		}
		h.mu.Unlock()
		return staffTunnelResponse{
			State:   "pending",
			Attempt: hex.EncodeToString(attemptID[:]),
		}
	}
}

func (h *StaffTunnelHandler) applyProve(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
	unavailable := staffTunnelResponse{State: staffTunnelUnavailableState}

	h.mu.Lock()
	if h.closed || ctx.Err() != nil {
		h.mu.Unlock()
		return unavailable
	}
	now := h.now()
	work := h.expireTimestampsLocked(now)
	cur := h.attempt
	if !cur.matchesIdentity(req) ||
		cur.phase != attemptPhaseLaunch ||
		!now.Before(cur.ticket.ExpiresAt) {
		h.mu.Unlock()
		h.runRetireWork(work)
		return unavailable
	}
	genOK, genWork := h.checkOnlineGenerationLocked(now, req.enrollment.Generation)
	if !genOK {
		h.mu.Unlock()
		h.runRetireWork(work)
		h.runRetireWork(genWork)
		return unavailable
	}
	cur.phase = attemptPhaseProving
	ticket := cur.ticket
	h.mu.Unlock()
	h.runRetireWork(work)

	accessCtx := context.WithValue(ctx, milepostAccessKey{}, req.milepostAccess)
	grant, audit := h.broker.redeem(accessCtx, req.actor, ticket.Token, cur.fleet, DeviceProof{
		PublicKey: req.publicKey[:],
		Signature: req.signature[:],
	})
	if audit.Outcome == InvalidDeviceProof {
		h.mu.Lock()
		if !h.closed && h.attempt == cur && !cur.cancelled && cur.phase == attemptPhaseProving {
			cur.phase = attemptPhaseLaunch
		}
		h.mu.Unlock()
		return unavailable
	}
	if audit.Outcome != Allowed {
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	h.mu.Lock()
	now = h.now()
	var onlineExpiry time.Time
	validAfterRedeem := !h.closed && ctx.Err() == nil && h.attempt == cur && !cur.cancelled &&
		h.online != nil && !h.online.superseded && h.online.enrollment == cur.enrollment &&
		now.Before(h.online.expiresAt) && now.Before(grant.ExpiresAt)
	if validAfterRedeem {
		onlineExpiry = h.online.expiresAt
	}
	h.mu.Unlock()
	if !validAfterRedeem {
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	scope, err := newStaffTunnelScope(
		grant,
		req.role,
		cur.id,
		ticket.Challenge,
		h.authorityKey,
		h.viewerOrigin,
		h.hostOrigin,
		h.hostSocketTarget,
	)
	if err != nil {
		h.retireSpecificAttempt(cur)
		return unavailable
	}
	if cur.payload.Console() {
		scope = scope.withConsole(cur.payload, cur.candidate, cur.admissionRevision)
	}

	hardDeadline := time.UnixMilli(scope.hardExpiryMillis()).UTC()
	minGrant := earlier(earlier(onlineExpiry, grant.ExpiresAt), hardDeadline)
	grantMs, ok := floorPositiveMillis(minGrant)
	if !ok {
		h.retireSpecificAttempt(cur)
		return unavailable
	}
	grantDeadline := time.UnixMilli(grantMs).UTC()
	if !grantDeadline.After(now) {
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	reg, err := h.newRegistration(scope, onlineExpiry, grant.ExpiresAt, now)
	if err != nil {
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	h.mu.Lock()
	createNow := h.now()
	if h.closed || ctx.Err() != nil || h.attempt != cur ||
		h.online == nil || h.online.superseded || h.online.enrollment != cur.enrollment ||
		!createNow.Before(h.online.expiresAt) || !createNow.Before(grantDeadline) ||
		!createNow.Before(time.UnixMilli(reg.registerByMillis())) {
		h.mu.Unlock()
		reg.invalidate()
		h.retireSpecificAttempt(cur)
		return unavailable
	}
	cur.phase = attemptPhaseCreatingSession
	cur.ticket = LaunchTicket{}
	cur.reg = reg
	h.reserveDestinationLocked()
	h.mu.Unlock()
	defer h.releaseDestination()

	sess, err := h.createSession(tunnel.SessionConfig{
		SessionID:    scope.rawSessionID(),
		Binding:      scope.bindingBytes(),
		Purpose:      tunnel.PurposeStaff,
		Payload:      scope.payload,
		ViewerOrigin: h.viewerOrigin,
		HostOrigin:   h.hostOrigin,
		HardExpiry:   hardDeadline,
		Renewable:    cur.fleet,
		GrantExpiry:  grantDeadline,
	}, createNow)
	if err != nil || sess == nil || sess.IDString() != grant.Binding.ID {
		if sess != nil {
			_, _ = sess.Stop(h.now())
		}
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	// Check the registration's monotonic deadline outside the handler lock.
	reg.mu.Lock()
	regErr := reg.checkUsableLocked(h.now(), scope)
	reg.mu.Unlock()

	h.mu.Lock()
	commitNow := h.now()
	if regErr != nil || h.closed || ctx.Err() != nil || h.attempt != cur ||
		h.online == nil || h.online.superseded || h.online.enrollment != cur.enrollment ||
		!commitNow.Before(h.online.expiresAt) || !commitNow.Before(grantDeadline) ||
		!commitNow.Before(time.UnixMilli(reg.registerByMillis())) {
		var lateWork staffTunnelRetireWork
		if h.attempt == cur {
			lateWork = h.detachAttemptLocked(commitNow, false)
		}
		h.mu.Unlock()
		_, _ = sess.Stop(commitNow)
		h.runRetireWork(lateWork)
		return unavailable
	}

	outcome := newStaffTunnelOutcome(sess)
	cur.phase = attemptPhaseRegisterHost
	cur.scope = scope
	cur.sess = sess
	cur.outcome = outcome
	cur.sessionID = sess.IDString()
	cur.grantExpiry = grantDeadline
	cur.renewalChallenge = grant.RenewalChallenge
	h.startOutcomeReaderLocked(outcome)
	h.mu.Unlock()

	ch := reg.challenge()
	binding := ch.bindingBytes()
	nonce := ch.nonceBytes()
	viewerOrigin, hostOrigin, hostSocketTarget := scope.origins()
	return staffTunnelResponse{
		State:   "register_required",
		Attempt: hex.EncodeToString(cur.id[:]),
		Session: sess.IDString(),
		Registration: &staffTunnelRegistrationResponse{
			Binding:            base64.RawURLEncoding.EncodeToString(binding[:]),
			Nonce:              base64.RawURLEncoding.EncodeToString(nonce[:]),
			RegisterByMs:       ch.registerByMillis(),
			AuthorityPublicKey: h.authorityPubB64,
			HardExpiryMs:       scope.hardExpiryMillis(),
			ViewerOrigin:       viewerOrigin,
			HostOrigin:         hostOrigin,
			HostSocketTarget:   hostSocketTarget,
			Payload:            scope.payload,
			AdmissionRevision:  scope.admissionRevision,
		},
	}
}

func (h *StaffTunnelHandler) applyRegisterHost(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
	unavailable := staffTunnelResponse{State: staffTunnelUnavailableState}

	h.mu.Lock()
	if h.closed || ctx.Err() != nil {
		h.mu.Unlock()
		return unavailable
	}
	now := h.now()
	work := h.expireTimestampsLocked(now)
	cur := h.attempt
	if !cur.matchesIdentity(req) ||
		cur.sessionID != req.session ||
		cur.phase != attemptPhaseRegisterHost || cur.reg == nil || cur.sess == nil ||
		!now.Before(cur.grantExpiry) {
		h.mu.Unlock()
		h.runRetireWork(work)
		return unavailable
	}
	genOK, genWork := h.checkOnlineGenerationLocked(now, req.enrollment.Generation)
	if !genOK {
		h.mu.Unlock()
		h.runRetireWork(work)
		h.runRetireWork(genWork)
		return unavailable
	}
	cur.phase = attemptPhaseRegisteringHost
	reg := cur.reg
	scope := cur.scope
	sess := cur.sess
	h.mu.Unlock()
	h.runRetireWork(work)

	err := reg.consume(
		now,
		scope,
		req.kx,
		req.sign,
		DeviceProof{
			PublicKey: req.publicKey[:],
			Signature: req.signature[:],
		},
	)
	if err != nil {
		if errors.Is(err, errInvalidStaffTunnelHostKeys) || errors.Is(err, errInvalidStaffTunnelProof) {
			h.mu.Lock()
			if !h.closed && h.attempt == cur && !cur.cancelled && cur.phase == attemptPhaseRegisteringHost {
				cur.phase = attemptPhaseRegisterHost
			}
			h.mu.Unlock()
			return unavailable
		}
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	regNow := h.now()
	tickets, err := sess.Register(tunnel.RoleHost, req.kx[:], req.sign[:], regNow)
	if err != nil {
		h.retireSpecificAttempt(cur)
		return unavailable
	}
	if err := h.relay.Add(sess); err != nil {
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	st := sess.Status(h.now())
	if st.State != tunnel.StateJoining && st.State != tunnel.StateActive {
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	h.mu.Lock()
	commitNow := h.now()
	if h.closed || ctx.Err() != nil || h.attempt != cur || cur.cancelled ||
		h.online == nil || h.online.superseded || h.online.enrollment != cur.enrollment ||
		!commitNow.Before(h.online.expiresAt) || !commitNow.Before(cur.grantExpiry) {
		var lateWork staffTunnelRetireWork
		if h.attempt == cur {
			lateWork = h.detachAttemptLocked(commitNow, false)
		}
		h.mu.Unlock()
		_, _ = sess.Stop(commitNow)
		h.runRetireWork(lateWork)
		return unavailable
	}
	cur.phase = attemptPhaseHostRegistered
	h.mu.Unlock()

	binding := scope.bindingBytes()
	viewerOrigin, hostOrigin, hostSocketTarget := scope.origins()
	return staffTunnelResponse{
		State: "connected",
		Bootstrap: &staffTunnelBootstrap{
			Role:               string(tunnel.RoleHost),
			SID:                sess.IDString(),
			Binding:            base64.RawURLEncoding.EncodeToString(binding[:]),
			Purpose:            tunnel.PurposeStaff,
			ViewerOrigin:       viewerOrigin,
			HostOrigin:         hostOrigin,
			SourceOrigin:       hostOrigin,
			SocketTarget:       hostSocketTarget,
			AuthorityPublicKey: h.authorityPubB64,
			HardExpiryMs:       scope.hardExpiryMillis(),
			Tickets: staffTunnelTickets{
				Control: tickets.Control,
				Media:   tickets.Media,
			},
			Payload: scope.payload,
		},
	}
}

func (h *StaffTunnelHandler) applyProgress(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
	unavailable := staffTunnelResponse{State: staffTunnelUnavailableState}

	h.mu.Lock()
	if h.closed || ctx.Err() != nil {
		h.mu.Unlock()
		return unavailable
	}
	now := h.now()
	work := h.expireTimestampsLocked(now)
	cur := h.attempt
	if !cur.matchesIdentity(req) ||
		cur.phase == attemptPhaseConnecting {
		h.mu.Unlock()
		h.runRetireWork(work)
		return unavailable
	}
	genOK, genWork := h.checkOnlineGenerationLocked(now, req.enrollment.Generation)
	if !genOK {
		h.mu.Unlock()
		h.runRetireWork(work)
		h.runRetireWork(genWork)
		return unavailable
	}
	phase := cur.phase
	sess := cur.sess
	sid := cur.scope.rawSessionID()
	hostReg := cur.hostRegistered()
	h.mu.Unlock()
	h.runRetireWork(work)

	if !hostReg {
		if (phase == attemptPhaseRegisterHost || phase == attemptPhaseRegisteringHost) && sess != nil {
			st := sess.Status(h.now())
			if st.State != tunnel.StateJoining && st.State != tunnel.StateActive {
				if st.State == tunnel.StateStopped || st.State == tunnel.StateExpired {
					cur.outcome.finish(st.State == tunnel.StateStopped && st.StopConfirmed)
				}
				h.retireSpecificAttempt(cur)
				return unavailable
			}
		}
		h.mu.Lock()
		checkNow := h.now()
		stillValid := !h.closed && ctx.Err() == nil && h.attempt == cur && !cur.cancelled &&
			h.online != nil && !h.online.superseded && h.online.enrollment == cur.enrollment &&
			checkNow.Before(h.online.expiresAt) &&
			(cur.ticket.ExpiresAt.IsZero() || checkNow.Before(cur.ticket.ExpiresAt)) &&
			(cur.grantExpiry.IsZero() || checkNow.Before(cur.grantExpiry))
		nowHostReg := stillValid && cur.hostRegistered()
		if nowHostReg {
			sess = cur.sess
			sid = cur.scope.rawSessionID()
		}
		h.mu.Unlock()
		if !stillValid {
			return unavailable
		}
		if !nowHostReg {
			return staffTunnelResponse{State: "pending"}
		}
	}

	refreshNow := h.now()
	if sess == nil || h.relay.Lookup(sid) != sess || h.relay.Refresh(sid, refreshNow) != nil {
		if sess != nil {
			if st := sess.Status(h.now()); st.State == tunnel.StateStopped || st.State == tunnel.StateExpired {
				cur.outcome.finish(st.State == tunnel.StateStopped && st.StopConfirmed)
			}
		}
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	h.mu.Lock()
	checkNow := h.now()
	ok := !h.closed && ctx.Err() == nil && h.attempt == cur && !cur.cancelled &&
		cur.hostRegistered() && h.online != nil && !h.online.superseded &&
		h.online.enrollment == cur.enrollment && checkNow.Before(h.online.expiresAt) &&
		checkNow.Before(cur.grantExpiry)
	h.mu.Unlock()
	if !ok {
		return unavailable
	}
	return staffTunnelResponse{State: "authorized"}
}

func (h *StaffTunnelHandler) applyViewer(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
	unavailable := staffTunnelResponse{State: staffTunnelUnavailableState}

	h.mu.Lock()
	if h.closed || ctx.Err() != nil {
		h.mu.Unlock()
		return unavailable
	}
	now := h.now()
	work := h.expireTimestampsLocked(now)
	cur := h.attempt
	if !cur.matchesIdentity(req) ||
		cur.phase != attemptPhaseHostRegistered || cur.sess == nil ||
		!now.Before(cur.grantExpiry) {
		h.mu.Unlock()
		h.runRetireWork(work)
		return unavailable
	}
	genOK, genWork := h.checkOnlineGenerationLocked(now, req.enrollment.Generation)
	if !genOK {
		h.mu.Unlock()
		h.runRetireWork(work)
		h.runRetireWork(genWork)
		return unavailable
	}
	cur.phase = attemptPhaseClaimingViewer
	sess := cur.sess
	scope := cur.scope
	sid := scope.rawSessionID()
	h.mu.Unlock()
	h.runRetireWork(work)

	if h.relay.Lookup(sid) != sess {
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	tickets, err := sess.Register(tunnel.RoleViewer, req.kx[:], req.sign[:], h.now())
	if err != nil {
		if errors.Is(err, tunnel.ErrInvalidKey) {
			h.mu.Lock()
			if !h.closed && h.attempt == cur && !cur.cancelled && cur.phase == attemptPhaseClaimingViewer {
				cur.phase = attemptPhaseHostRegistered
			}
			h.mu.Unlock()
			return unavailable
		}
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	st := sess.Status(h.now())
	if (st.State != tunnel.StateJoining && st.State != tunnel.StateActive) || h.relay.Lookup(sid) != sess {
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	h.mu.Lock()
	commitNow := h.now()
	if h.closed || ctx.Err() != nil || h.attempt != cur || cur.cancelled ||
		h.online == nil || h.online.superseded || h.online.enrollment != cur.enrollment ||
		!commitNow.Before(h.online.expiresAt) || !commitNow.Before(cur.grantExpiry) {
		var lateWork staffTunnelRetireWork
		if h.attempt == cur {
			lateWork = h.detachAttemptLocked(commitNow, false)
		}
		h.mu.Unlock()
		_, _ = sess.Stop(commitNow)
		h.runRetireWork(lateWork)
		return unavailable
	}
	cur.phase = attemptPhaseConnected
	h.mu.Unlock()

	binding := scope.bindingBytes()
	viewerOrigin, hostOrigin, _ := scope.origins()
	return staffTunnelResponse{
		State:    "connected",
		issuerMs: st.IssuerTime.UnixMilli(),
		Bootstrap: &staffTunnelBootstrap{
			Role:               string(tunnel.RoleViewer),
			SID:                sess.IDString(),
			Binding:            base64.RawURLEncoding.EncodeToString(binding[:]),
			Purpose:            tunnel.PurposeStaff,
			ViewerOrigin:       viewerOrigin,
			HostOrigin:         hostOrigin,
			SourceOrigin:       viewerOrigin,
			SocketTarget:       h.viewerSocketTarget,
			AuthorityPublicKey: h.authorityPubB64,
			HardExpiryMs:       scope.hardExpiryMillis(),
			Tickets: staffTunnelTickets{
				Control: tickets.Control,
				Media:   tickets.Media,
			},
			Payload: scope.payload,
		},
	}
}

func (h *StaffTunnelHandler) applyChallengeMedia(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
	unavailable := staffTunnelResponse{State: staffTunnelUnavailableState}

	h.mu.Lock()
	if h.closed || ctx.Err() != nil {
		h.mu.Unlock()
		return unavailable
	}
	now := h.now()
	work := h.expireTimestampsLocked(now)
	cur := h.attempt
	if !cur.matchesIdentity(req) ||
		!cur.hostRegistered() || cur.renewing || cur.sess == nil ||
		cur.sessionID != req.session ||
		!now.Before(cur.grantExpiry) {
		h.mu.Unlock()
		h.runRetireWork(work)
		return unavailable
	}
	genOK, genWork := h.checkOnlineGenerationLocked(now, req.enrollment.Generation)
	if !genOK {
		h.mu.Unlock()
		h.runRetireWork(work)
		h.runRetireWork(genWork)
		return unavailable
	}
	sess := cur.sess
	sid := cur.scope.rawSessionID()
	challenge := cur.renewalChallenge
	h.mu.Unlock()
	h.runRetireWork(work)

	st := sess.Status(h.now())
	if (st.State != tunnel.StateJoining && st.State != tunnel.StateActive) || h.relay.Lookup(sid) != sess {
		if st.State == tunnel.StateStopped || st.State == tunnel.StateExpired {
			cur.outcome.finish(st.State == tunnel.StateStopped && st.StopConfirmed)
		}
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	h.mu.Lock()
	checkNow := h.now()
	ok := !h.closed && ctx.Err() == nil && h.attempt == cur && !cur.cancelled &&
		cur.hostRegistered() && !cur.renewing && cur.renewalChallenge == challenge &&
		h.online != nil && !h.online.superseded && h.online.enrollment == cur.enrollment &&
		checkNow.Before(h.online.expiresAt) && checkNow.Before(cur.grantExpiry)
	h.mu.Unlock()
	if !ok {
		return unavailable
	}
	return staffTunnelResponse{
		State:     "renewal",
		Challenge: hex.EncodeToString(challenge.SigningBytes()),
	}
}

func (h *StaffTunnelHandler) applyRenewMedia(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
	unavailable := staffTunnelResponse{State: staffTunnelUnavailableState}

	h.mu.Lock()
	if h.closed || ctx.Err() != nil {
		h.mu.Unlock()
		return unavailable
	}
	now := h.now()
	work := h.expireTimestampsLocked(now)
	cur := h.attempt
	if !cur.matchesIdentity(req) ||
		!cur.hostRegistered() || cur.renewing || cur.sess == nil ||
		cur.sessionID != req.session ||
		!now.Before(cur.grantExpiry) {
		h.mu.Unlock()
		h.runRetireWork(work)
		return unavailable
	}
	genOK, genWork := h.checkOnlineGenerationLocked(now, req.enrollment.Generation)
	if !genOK {
		h.mu.Unlock()
		h.runRetireWork(work)
		h.runRetireWork(genWork)
		return unavailable
	}
	cur.renewing = true
	sess := cur.sess
	sid := cur.scope.rawSessionID()
	hardMs := cur.scope.hardExpiryMillis()
	h.mu.Unlock()
	h.runRetireWork(work)

	st := sess.Status(h.now())
	if (st.State != tunnel.StateJoining && st.State != tunnel.StateActive) || h.relay.Lookup(sid) != sess {
		if st.State == tunnel.StateStopped || st.State == tunnel.StateExpired {
			cur.outcome.finish(st.State == tunnel.StateStopped && st.StopConfirmed)
		}
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	accessCtx := context.WithValue(ctx, milepostAccessKey{}, req.milepostAccess)
	grant, audit := h.broker.Renew(accessCtx, req.actor, req.session, DeviceProof{
		PublicKey: req.publicKey[:],
		Signature: req.signature[:],
	})
	if audit.Outcome == InvalidDeviceProof || audit.Outcome == InProgress {
		h.mu.Lock()
		if h.attempt == cur {
			cur.renewing = false
		}
		h.mu.Unlock()
		return unavailable
	}
	if audit.Outcome != Allowed {
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	h.mu.Lock()
	renewNow := h.now()
	var onlineExpiry, prevGrantExpiry time.Time
	stillLive := !h.closed && ctx.Err() == nil && h.attempt == cur && !cur.cancelled &&
		cur.hostRegistered() && h.online != nil && !h.online.superseded &&
		h.online.enrollment == cur.enrollment &&
		renewNow.Before(h.online.expiresAt) && renewNow.Before(cur.grantExpiry)
	if stillLive {
		onlineExpiry = h.online.expiresAt
		prevGrantExpiry = cur.grantExpiry
	}
	h.mu.Unlock()
	if !stillLive {
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	hardDeadline := time.UnixMilli(hardMs).UTC()
	candidate := earlier(earlier(onlineExpiry, grant.ExpiresAt), hardDeadline)
	candidateMs, ok := floorPositiveMillis(candidate)
	if !ok {
		h.retireSpecificAttempt(cur)
		return unavailable
	}
	newGrantDeadline := time.UnixMilli(candidateMs).UTC()
	if newGrantDeadline.Before(prevGrantExpiry) || !newGrantDeadline.After(renewNow) {
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	if err := sess.ExtendGrant(newGrantDeadline, renewNow); err != nil || h.relay.Lookup(sid) != sess {
		if stEnd := sess.Status(h.now()); stEnd.State == tunnel.StateStopped || stEnd.State == tunnel.StateExpired {
			cur.outcome.finish(stEnd.State == tunnel.StateStopped && stEnd.StopConfirmed)
		}
		h.retireSpecificAttempt(cur)
		return unavailable
	}

	h.mu.Lock()
	commitNow := h.now()
	if h.closed || ctx.Err() != nil || h.attempt != cur || cur.cancelled ||
		!cur.hostRegistered() || h.online == nil || h.online.superseded ||
		h.online.enrollment != cur.enrollment ||
		!commitNow.Before(h.online.expiresAt) || !commitNow.Before(cur.grantExpiry) {
		var lateWork staffTunnelRetireWork
		if h.attempt == cur {
			lateWork = h.detachAttemptLocked(commitNow, false)
		}
		h.mu.Unlock()
		h.runRetireWork(lateWork)
		return unavailable
	}
	if newGrantDeadline.After(cur.grantExpiry) {
		cur.grantExpiry = newGrantDeadline
	}
	cur.renewalChallenge = grant.RenewalChallenge
	cur.renewing = false
	h.mu.Unlock()

	return staffTunnelResponse{State: "renewed"}
}

func (h *StaffTunnelHandler) applyStop(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
	unavailable := staffTunnelResponse{State: staffTunnelUnavailableState}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return unavailable
	}
	now := h.now()
	work := h.expireTimestampsLocked(now)

	cur := h.attempt
	if cur.matchesIdentity(req) && cur.phase != attemptPhaseConnecting {
		if req.enrollment.Generation != cur.enrollment.Generation {
			_, genWork := h.checkOnlineGenerationLocked(now, req.enrollment.Generation)
			h.mu.Unlock()
			h.runRetireWork(work)
			h.runRetireWork(genWork)
			return unavailable
		}
		creatingSession := cur.phase == attemptPhaseCreatingSession
		outcome := cur.outcome
		stopWork := h.detachAttemptLocked(now, false)
		if outcome != nil {
			h.inFlightReceipts.Add(1)
		}
		h.mu.Unlock()
		h.runRetireWork(work)
		h.runRetireWork(stopWork)
		if creatingSession {
			return staffTunnelResponse{State: "stop_unconfirmed"}
		}
		if outcome == nil {
			return staffTunnelResponse{State: "stopped"}
		}
		defer h.inFlightReceipts.Done()
		return h.awaitStopOutcome(ctx, outcome)
	}

	rec := h.receipt
	if rec != nil && now.Before(rec.until) &&
		rec.attempt == req.attempt && rec.actor == req.actor &&
		rec.role == req.role && rec.enrollment == req.enrollment {
		if rec.preSession {
			h.receipt = nil
			h.mu.Unlock()
			h.runRetireWork(work)
			return staffTunnelResponse{State: "stopped"}
		}
		if rec.creatingSession {
			h.mu.Unlock()
			h.runRetireWork(work)
			return staffTunnelResponse{State: "stop_unconfirmed"}
		}
		if rec.sid != ([sessionIDBytes]byte{}) && rec.outcome != nil {
			outcome := rec.outcome
			h.inFlightReceipts.Add(1)
			h.mu.Unlock()
			h.runRetireWork(work)
			defer h.inFlightReceipts.Done()
			_, _ = outcome.sess.Stop(h.now())
			return h.awaitStopOutcome(ctx, outcome)
		}
	}

	h.mu.Unlock()
	h.runRetireWork(work)
	return unavailable
}

func (h *StaffTunnelHandler) awaitStopOutcome(ctx context.Context, outcome *staffTunnelOutcome) staffTunnelResponse {
	resp := staffTunnelResponse{State: "stop_unconfirmed"}
	if outcome == nil || ctx.Err() != nil {
		return resp
	}
	if st := outcome.sess.Status(h.now()); st.State == tunnel.StateStopped || st.State == tunnel.StateExpired {
		outcome.finish(st.State == tunnel.StateStopped && st.StopConfirmed)
	}
	waitCtx, cancel := context.WithTimeout(ctx, milepostStopWait)
	defer cancel()

	select {
	case <-outcome.done:
		if ctx.Err() == nil && waitCtx.Err() == nil && outcome.isConfirmed() {
			resp.State = "stop_confirmed"
		}
	case <-h.shutdownDone:
	case <-waitCtx.Done():
		if st := outcome.sess.Status(h.now()); st.State == tunnel.StateStopped || st.State == tunnel.StateExpired {
			outcome.finish(st.State == tunnel.StateStopped && st.StopConfirmed)
		}
		if ctx.Err() == nil && waitCtx.Err() == nil && outcome.isConfirmed() {
			resp.State = "stop_confirmed"
		}
	}
	return resp
}

func (h *StaffTunnelHandler) sanitizeResponse(req staffTunnelRequest, resp staffTunnelResponse) staffTunnelResponse {
	unavailable := staffTunnelResponse{
		Protocol: staffTunnelProtocol,
		State:    staffTunnelUnavailableState,
	}
	if resp.State == "" || resp.State == staffTunnelUnavailableState {
		return unavailable
	}
	if req.op == "registration_open" || req.op == "registration_status" {
		return sanitizeStaffTunnelLeaseResponse(req, resp, unavailable)
	}
	if resp.Lease != "" || resp.Nonce != "" || resp.Generation != 0 || resp.RetiredGeneration != 0 {
		return unavailable
	}
	if resp.WakePending != nil && (h.slots == nil || !req.wakeHint || req.op != "poll" || !req.payload.Console() || resp.State != "registered") {
		return unavailable
	}
	taken, ok := takeConsoleFields(req, &resp)
	if !ok {
		return unavailable
	}
	return h.sanitizeSharedResponse(req, resp, unavailable).withConsoleFields(taken)
}

// sanitizeSharedResponse checks everything that both kinds of registration have in common.
func (h *StaffTunnelHandler) sanitizeSharedResponse(req staffTunnelRequest, resp, unavailable staffTunnelResponse) staffTunnelResponse {
	switch req.op {
	case "poll":
		switch resp.State {
		case "registered":
			if !hasNoExtraResponseFields(resp) {
				return unavailable
			}
			return staffTunnelResponse{
				Protocol: staffTunnelProtocol,
				State:    "registered",
			}
		case "launch":
			if resp.Binding != "" || resp.Session != "" || resp.Registration != nil || resp.Bootstrap != nil ||
				!validLowerHexNonzero(resp.Attempt, milepostAttemptBytes) ||
				resp.StaffID <= 0 || (h.slots == nil && resp.StaffID != h.scope.StaffID) ||
				(resp.Role != RoleAdmin && resp.Role != RoleTech) ||
				!h.validChallengeResponse(req, resp.Challenge, LaunchDeviceProof, resp.StaffID) {
				return unavailable
			}
			return staffTunnelResponse{
				Protocol:  staffTunnelProtocol,
				State:     "launch",
				Attempt:   resp.Attempt,
				StaffID:   resp.StaffID,
				Role:      resp.Role,
				Challenge: resp.Challenge,
			}
		}
	case "console_locked":
		if resp.State == "locked" && hasNoExtraResponseFields(resp) {
			return staffTunnelResponse{Protocol: staffTunnelProtocol, State: "locked"}
		}
	case "status":
		switch resp.State {
		case "waiting", "locked":
			if !hasNoExtraResponseFields(resp) {
				return unavailable
			}
			return staffTunnelResponse{
				Protocol: staffTunnelProtocol,
				State:    resp.State,
			}
		case "ready":
			if resp.Attempt != "" || resp.StaffID != 0 || resp.Role != "" || resp.Challenge != "" ||
				resp.Session != "" || resp.Registration != nil || resp.Bootstrap != nil ||
				!validLowerHexNonzero(resp.Binding, sha256.Size) {
				return unavailable
			}
			return staffTunnelResponse{
				Protocol: staffTunnelProtocol,
				State:    "ready",
				Binding:  resp.Binding,
			}
		}
	case "connect":
		if resp.State == "pending" &&
			resp.Binding == "" && resp.StaffID == 0 && resp.Role == "" && resp.Challenge == "" &&
			resp.Session == "" && resp.Registration == nil && resp.Bootstrap == nil &&
			validLowerHexNonzero(resp.Attempt, milepostAttemptBytes) {
			return staffTunnelResponse{
				Protocol: staffTunnelProtocol,
				State:    "pending",
				Attempt:  resp.Attempt,
			}
		}
	case "prove":
		if resp.State == "register_required" &&
			resp.Binding == "" && resp.StaffID == 0 && resp.Role == "" && resp.Challenge == "" &&
			resp.Bootstrap == nil && resp.Registration != nil &&
			validLowerHexNonzero(resp.Attempt, milepostAttemptBytes) &&
			validCanonicalB64Nonzero(resp.Session, sessionIDBytes) &&
			h.validRegistrationResponse(resp.Registration) {
			regCopy := *resp.Registration
			return staffTunnelResponse{
				Protocol:     staffTunnelProtocol,
				State:        "register_required",
				Attempt:      resp.Attempt,
				Session:      resp.Session,
				Registration: &regCopy,
			}
		}
	case "register_host":
		if resp.State == "connected" &&
			hasNoFlatOrRegistrationFields(resp) &&
			h.validBootstrapResponse(resp.Bootstrap, string(tunnel.RoleHost), h.hostOrigin, h.hostSocketTarget) {
			bootCopy := *resp.Bootstrap
			return staffTunnelResponse{
				Protocol:  staffTunnelProtocol,
				State:     "connected",
				Bootstrap: &bootCopy,
			}
		}
	case "progress":
		if (resp.State == "pending" || resp.State == "authorized") && hasNoExtraResponseFields(resp) {
			return staffTunnelResponse{
				Protocol: staffTunnelProtocol,
				State:    resp.State,
			}
		}
	case "viewer":
		if resp.State == "connected" &&
			hasNoFlatOrRegistrationFields(resp) &&
			h.validBootstrapResponse(resp.Bootstrap, string(tunnel.RoleViewer), h.viewerOrigin, h.viewerSocketTarget) {
			bootCopy := *resp.Bootstrap
			return staffTunnelResponse{
				Protocol:  staffTunnelProtocol,
				State:     "connected",
				Bootstrap: &bootCopy,
			}
		}
	case "challenge_media":
		if resp.State == "renewal" &&
			resp.Binding == "" && resp.Attempt == "" && resp.StaffID == 0 && resp.Role == "" &&
			resp.Session == "" && resp.Registration == nil && resp.Bootstrap == nil &&
			h.validChallengeResponse(req, resp.Challenge, RenewDeviceProof, req.actor) {
			return staffTunnelResponse{
				Protocol:  staffTunnelProtocol,
				State:     "renewal",
				Challenge: resp.Challenge,
			}
		}
	case "renew_media":
		if resp.State == "renewed" && hasNoExtraResponseFields(resp) {
			return staffTunnelResponse{
				Protocol: staffTunnelProtocol,
				State:    "renewed",
			}
		}
	case "stop":
		if (resp.State == "stopped" || resp.State == "stop_confirmed" || resp.State == "stop_unconfirmed") &&
			hasNoExtraResponseFields(resp) {
			return staffTunnelResponse{
				Protocol: staffTunnelProtocol,
				State:    resp.State,
			}
		}
	}
	return unavailable
}

func hasNoExtraResponseFields(resp staffTunnelResponse) bool {
	return resp.Binding == "" &&
		resp.Attempt == "" &&
		resp.StaffID == 0 &&
		resp.Role == "" &&
		resp.Challenge == "" &&
		resp.Session == "" &&
		resp.Registration == nil &&
		resp.Bootstrap == nil
}

func hasNoFlatOrRegistrationFields(resp staffTunnelResponse) bool {
	return resp.Binding == "" &&
		resp.Attempt == "" &&
		resp.StaffID == 0 &&
		resp.Role == "" &&
		resp.Challenge == "" &&
		resp.Session == "" &&
		resp.Registration == nil
}

func (h *StaffTunnelHandler) validRegistrationResponse(reg *staffTunnelRegistrationResponse) bool {
	return reg != nil &&
		validCanonicalB64Nonzero(reg.Binding, sha256.Size) &&
		validCanonicalB64Nonzero(reg.Nonce, sha256.Size) &&
		reg.RegisterByMs > h.now().UnixMilli() &&
		reg.HardExpiryMs >= reg.RegisterByMs &&
		reg.AuthorityPublicKey == h.authorityPubB64 &&
		reg.ViewerOrigin == h.viewerOrigin &&
		reg.HostOrigin == h.hostOrigin &&
		reg.HostSocketTarget == h.hostSocketTarget
}

func (h *StaffTunnelHandler) validBootstrapResponse(
	boot *staffTunnelBootstrap,
	wantRole, wantSourceOrigin, wantSocketTarget string,
) bool {
	return boot != nil &&
		boot.Role == wantRole &&
		validCanonicalB64Nonzero(boot.SID, sessionIDBytes) &&
		validCanonicalB64Nonzero(boot.Binding, sha256.Size) &&
		boot.Purpose == tunnel.PurposeStaff &&
		boot.ViewerOrigin == h.viewerOrigin &&
		boot.HostOrigin == h.hostOrigin &&
		boot.SourceOrigin == wantSourceOrigin &&
		boot.SocketTarget == wantSocketTarget &&
		boot.AuthorityPublicKey == h.authorityPubB64 &&
		boot.HardExpiryMs > h.now().UnixMilli() &&
		validCanonicalB64Nonzero(boot.Tickets.Control, staffTunnelKeyBytes) &&
		validCanonicalB64Nonzero(boot.Tickets.Media, staffTunnelKeyBytes) &&
		boot.Tickets.Control != boot.Tickets.Media
}

func validLowerHexNonzero(encoded string, byteLen int) bool {
	if byteLen <= 0 || len(encoded) != byteLen*2 {
		return false
	}
	buf := make([]byte, byteLen)
	if !decodeMilepostHex(encoded, buf) {
		return false
	}
	for _, b := range buf {
		if b != 0 {
			return true
		}
	}
	return false
}

func (h *StaffTunnelHandler) validChallengeResponse(
	req staffTunnelRequest, encoded string, operation DeviceOperation, actor StaffID,
) bool {
	if !req.enrollment.valid() || req.enrollment.Destination != h.scope.Destination {
		return false
	}
	if h.slots == nil {
		actor = h.scope.StaffID
	}
	if actor <= 0 {
		return false
	}
	expected := DeviceChallenge{
		Operation:  operation,
		StaffID:    actor,
		Enrollment: req.enrollment,
	}
	if operation == RenewDeviceProof {
		sid, ok := decodeCanonicalSessionID(req.session)
		if !ok {
			return false
		}
		expected.SessionID = sid
	}
	want := expected.SigningBytes()
	got := make([]byte, len(want))
	if !decodeMilepostHex(encoded, got) {
		return false
	}
	nonceStart := len(want) - sha256.Size
	return bytes.Equal(got[:nonceStart], want[:nonceStart]) &&
		!bytes.Equal(got[nonceStart:], want[nonceStart:])
}

func validCanonicalB64Nonzero(encoded string, byteLen int) bool {
	if byteLen <= 0 || len(encoded) != base64.RawURLEncoding.EncodedLen(byteLen) {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) != byteLen || base64.RawURLEncoding.EncodeToString(decoded) != encoded {
		return false
	}
	return !bytes.Equal(decoded, make([]byte, byteLen))
}
