package tunnel

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	PathControl, PathMedia              = "/frontera/v2/control", "/frontera/v2/media"
	TypeServerChallenge                 = "challenge"
	TypeServerReady, TypeClientStop     = "ready", "stop"
	MaxHostMediaBytes                   = 262144
	MaxViewerMediaBytes                 = 16384
	admissionTimeout, writeTimeout      = 3 * time.Second, 3 * time.Second
	terminalWriteTimeout, watchdogTick  = time.Second, 100 * time.Millisecond
	maxAdmissionBytes, maxUnauthSockets = 256, 64
	maxActiveRelayHubs                  = 256
	ctrlQueueDepth, mediaQueueDepth     = 24, 64
	maxViewerOutQueue, maxHostOutQueue  = 4 << 20, 512 << 10
	ctrlBurstFrames, ctrlFramesPerSec   = 8, 4
	ctrlBurstBytes, ctrlBytesPerSec     = 32 << 10, 16 << 10
	maxCtrlFrames, maxCtrlBytes         = 100_000, 64 << 20
	mediaBurstFrames, mediaFramesPerSec = 240, 240
	hostBurstBytes, hostBytesPerSec     = 16 << 20, 32 << 20
	viewerBurstBytes, viewerBytesPerSec = 512 << 10, 1 << 20
	maxMediaFrames, maxMediaBytes       = 50_000_000, 64 << 30
)

var (
	ErrInvalidRelay    = errors.New("tunnel: invalid relay configuration")
	ErrInvalidHost     = errors.New("tunnel: invalid host authority")
	ErrRelayClosed     = errors.New("tunnel: relay closed")
	ErrSessionExists   = errors.New("tunnel: session already registered")
	ErrSessionNotFound = errors.New("tunnel: session not found")
	readyFrameBytes    = []byte(`{"type":"ready"}`)
)

type HandlerConfig struct {
	Relay        *Relay
	Role         Role
	Host, Origin string
}

type Relay struct {
	ctx       context.Context
	cancel    context.CancelFunc
	unauthSem chan struct{}
	closed    atomic.Bool
	wg        sync.WaitGroup
	mu        sync.Mutex
	sweeping  bool
	sessions  map[[16]byte]*Session
	hubs      map[[16]byte]*sessionHub
}

func NewRelay() *Relay {
	ctx, cancel := context.WithCancel(context.Background())
	return &Relay{
		ctx: ctx, cancel: cancel,
		unauthSem: make(chan struct{}, maxUnauthSockets),
		sessions:  make(map[[16]byte]*Session),
		hubs:      make(map[[16]byte]*sessionHub),
	}
}

func (r *Relay) Add(s *Session) error {
	if r == nil || s == nil {
		return ErrInvalidRelay
	}
	sid := s.ID()
	if isZero(sid[:]) {
		return ErrInvalidScope
	}
	if isSessionFinished(s) {
		return ErrSessionEnded
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed.Load() {
		return ErrRelayClosed
	}
	r.reapSessionsLocked()
	if _, exists := r.sessions[sid]; exists {
		return ErrSessionExists
	}
	if _, draining := r.hubs[sid]; draining {
		return ErrSessionExists
	}
	if r.activeSlotCountLocked() >= maxActiveRelayHubs {
		return ErrInvalidRelay
	}
	r.sessions[sid] = s
	r.ensureSweeperLocked()
	return nil
}

func (r *Relay) Remove(sid [16]byte) {
	if r == nil || isZero(sid[:]) {
		return
	}
	r.mu.Lock()
	s := r.sessions[sid]
	delete(r.sessions, sid)
	h := r.hubs[sid]
	if s == nil && h != nil {
		s = h.sess
	}
	r.mu.Unlock()
	if s != nil {
		now := sessionNow(s)
		_, _ = s.Stop(now)
		if h != nil && h.sess == s {
			h.syncState(now)
		}
	}
}

func (r *Relay) Lookup(sid [16]byte) *Session {
	if r == nil || isZero(sid[:]) {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed.Load() {
		return nil
	}
	s := r.sessions[sid]
	if s != nil && isSessionFinished(s) {
		delete(r.sessions, sid)
		return nil
	}
	return s
}

func (r *Relay) Refresh(sid [16]byte, now time.Time) error {
	if r == nil || isZero(sid[:]) {
		return ErrInvalidRelay
	}
	r.mu.Lock()
	if r.closed.Load() {
		r.mu.Unlock()
		return ErrRelayClosed
	}
	s := r.sessions[sid]
	if s != nil && isSessionFinished(s) {
		delete(r.sessions, sid)
		s = nil
	}
	r.mu.Unlock()
	if s == nil {
		return ErrSessionNotFound
	}
	err := s.RefreshProgress(now)
	if errors.Is(err, ErrSessionEnded) {
		r.retireIfFinished(sid, s)
	}
	return err
}

// DrainTerminalControls gives attached control writers time to finish terminal
// delivery after the caller has stopped admission and collected Stop outcomes.
// The caller supplies one deadline for all hubs and still owns Close.
func (r *Relay) DrainTerminalControls(ctx context.Context) {
	r.mu.Lock()
	hubs := make([]*sessionHub, 0, len(r.hubs))
	for _, hub := range r.hubs {
		hubs = append(hubs, hub)
	}
	r.mu.Unlock()

	done := make(chan struct{}, len(hubs))
	for _, hub := range hubs {
		go func() {
			hub.waitForTerminalControls(ctx)
			done <- struct{}{}
		}()
	}
	for range hubs {
		select {
		case <-done:
		case <-ctx.Done():
			return
		case <-r.ctx.Done():
			return
		}
	}
}

func (r *Relay) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	var (
		hubs      []*sessionHub
		sessions  []*Session
		firstCall bool
	)
	if !r.closed.Swap(true) {
		firstCall = true
		r.wg.Add(1)
		r.cancel()
		seen := make(map[*Session]struct{}, len(r.sessions)+len(r.hubs))
		for _, s := range r.sessions {
			if s != nil {
				seen[s] = struct{}{}
				sessions = append(sessions, s)
			}
		}
		for _, h := range r.hubs {
			if h != nil {
				hubs = append(hubs, h)
				if h.sess != nil {
					if _, ok := seen[h.sess]; !ok {
						seen[h.sess] = struct{}{}
						sessions = append(sessions, h.sess)
					}
				}
			}
		}
		clear(r.sessions)
		clear(r.hubs)
	}
	r.mu.Unlock()
	if firstCall {
		for _, h := range hubs {
			h.abortAll()
		}
		for _, s := range sessions {
			revokeSession(s)
		}
		r.wg.Done()
	}
	r.wg.Wait()
	return nil
}

func (r *Relay) activeSlotCountLocked() int {
	n := len(r.sessions)
	for id := range r.hubs {
		if _, ok := r.sessions[id]; !ok {
			n++
		}
	}
	return n
}

func (r *Relay) reapSessionsLocked() {
	for id, s := range r.sessions {
		if isSessionFinished(s) {
			delete(r.sessions, id)
		}
	}
}

func (r *Relay) retireIfFinished(sid [16]byte, s *Session) {
	if r == nil || s == nil || !isSessionFinished(s) {
		return
	}
	r.mu.Lock()
	if r.sessions[sid] == s {
		delete(r.sessions, sid)
	}
	h := r.hubs[sid]
	r.mu.Unlock()
	if h != nil && h.sess == s {
		h.syncState(h.now())
	}
}

func (r *Relay) isCurrentSession(sid [16]byte, s *Session) bool {
	if r == nil || s == nil {
		return false
	}
	r.mu.Lock()
	ok := !r.closed.Load() && r.sessions[sid] == s
	r.mu.Unlock()
	return ok
}

func (r *Relay) ensureSweeperLocked() {
	if r.sweeping || r.closed.Load() {
		return
	}
	r.sweeping = true
	r.wg.Add(1)
	go r.sweepLoop()
}

func (r *Relay) sweepLoop() {
	defer r.wg.Done()
	t := time.NewTicker(watchdogTick)
	defer t.Stop()
	for {
		select {
		case <-r.ctx.Done():
			r.mu.Lock()
			r.sweeping = false
			r.mu.Unlock()
			return
		case <-t.C:
			r.mu.Lock()
			if r.closed.Load() {
				r.sweeping = false
				r.mu.Unlock()
				return
			}
			r.reapSessionsLocked()
			if len(r.sessions) == 0 && len(r.hubs) == 0 {
				r.sweeping = false
				r.mu.Unlock()
				return
			}
			r.mu.Unlock()
		}
	}
}

func isSessionFinished(s *Session) bool {
	if s == nil {
		return true
	}
	st := s.Status(sessionNow(s))
	return st.State == StateStopped || st.State == StateExpired
}

func revokeSession(s *Session) {
	if s == nil {
		return
	}
	now := sessionNow(s)
	for _, role := range []Role{RoleHost, RoleViewer} {
		s.Disconnect(role, LaneControl, now)
		s.Disconnect(role, LaneMedia, now)
	}
	_, _ = s.Stop(now)
}

func (r *Relay) getOrCreateHub(s *Session) (*sessionHub, bool) {
	if isSessionFinished(s) {
		r.retireIfFinished(s.ID(), s)
		return nil, false
	}
	sid := s.ID()
	r.mu.Lock()
	if r.closed.Load() || r.sessions[sid] != s {
		r.mu.Unlock()
		return nil, false
	}
	if h := r.hubs[sid]; h != nil {
		ok := h.sess == s && !h.isClosed()
		r.mu.Unlock()
		if !ok {
			return nil, false
		}
		return h, true
	}
	if len(r.hubs) >= maxActiveRelayHubs {
		r.mu.Unlock()
		return nil, false
	}
	r.wg.Add(1)
	mediaCtx, mediaCancel := context.WithCancel(r.ctx)
	termCtx, termCancel := context.WithCancel(r.ctx)
	h := &sessionHub{relay: r, sess: s, mediaCtx: mediaCtx, mediaCancel: mediaCancel, termCtx: termCtx, termCancel: termCancel}
	r.hubs[sid] = h
	r.mu.Unlock()
	go func() {
		defer r.wg.Done()
		t := time.NewTicker(watchdogTick)
		defer t.Stop()
		for {
			select {
			case <-h.termCtx.Done():
				return
			case <-t.C:
				h.syncState(h.now())
				h.wakeDueReply()
			}
		}
	}()
	return h, true
}

func NewHandler(cfg HandlerConfig) (http.Handler, error) {
	if cfg.Relay == nil {
		return nil, ErrInvalidRelay
	}
	if cfg.Role != RoleViewer && cfg.Role != RoleHost {
		return nil, ErrInvalidRole
	}
	if c, err := parseHTTPSOrigin("https://" + cfg.Host); cfg.Host == "" || err != nil || c != "https://"+cfg.Host {
		return nil, ErrInvalidHost
	}
	if c, err := parseHTTPSOrigin(cfg.Origin); err != nil || c != cfg.Origin {
		return nil, ErrInvalidOrigin
	}
	return &audienceHandler{relay: cfg.Relay, role: cfg.Role, host: cfg.Host, origin: cfg.Origin}, nil
}

type audienceHandler struct {
	relay        *Relay
	role         Role
	host, origin string
}

func (h *audienceHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.relay.closed.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	lane, code := validateUpgradeRequest(r, h.host, h.origin)
	if code != 0 {
		w.WriteHeader(code)
		return
	}
	select {
	case h.relay.unauthSem <- struct{}{}:
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	held := true
	release := func() {
		if held {
			held = false
			<-h.relay.unauthSem
		}
	}
	defer release()

	h.relay.mu.Lock()
	if h.relay.closed.Load() {
		h.relay.mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	h.relay.wg.Add(1)
	h.relay.mu.Unlock()
	defer h.relay.wg.Done()

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	var paired bool
	sess, ok := h.admitFirstFrame(conn, lane, &paired)
	if !ok {
		rejectSocket(conn)
		return
	}
	release()

	hub, ok := h.relay.getOrCreateHub(sess)
	if !ok {
		sess.Disconnect(h.role, lane, sessionNow(sess))
		rejectSocket(conn)
		return
	}
	lc := newLaneConn(conn, h.role, lane, sess.limits)
	lc.paired = paired
	if !hub.attach(lc) {
		sess.Disconnect(h.role, lane, hub.now())
		hub.syncState(hub.now())
		rejectSocket(conn)
		return
	}
	defer hub.detach(lc)
	hub.serveLane(lc)
}

func (h *audienceHandler) admitFirstFrame(conn *websocket.Conn, lane Lane, paired *bool) (*Session, bool) {
	conn.SetReadLimit(maxAdmissionBytes + 1)
	ctx, cancel := context.WithTimeout(h.relay.ctx, admissionTimeout)
	defer cancel()
	typ, raw, err := conn.Read(ctx)
	if err != nil || typ != websocket.MessageText || len(raw) == 0 || len(raw) > maxAdmissionBytes {
		return nil, false
	}
	fields, err := decodeStrictObject(raw, "sid", "ticket")
	if err != nil && h.role == RoleViewer && lane == LaneControl {
		fields, err = decodeStrictObject(raw, "sid", "ticket", "reply")
		var option string
		if err != nil || unmarshalStrictString(fields["reply"], &option) != nil || option != "paired-v1" {
			return nil, false
		}
		*paired = true
	}
	if err != nil {
		return nil, false
	}
	var sidB64, ticketB64 string
	if unmarshalStrictString(fields["sid"], &sidB64) != nil || unmarshalStrictString(fields["ticket"], &ticketB64) != nil {
		return nil, false
	}
	sidBytes, err1 := decodeB64URLFixed(sidB64, 16)
	rawTicket, err2 := decodeB64URLFixed(ticketB64, 32)
	clear(rawTicket)
	if err1 != nil || err2 != nil {
		return nil, false
	}
	var sid [16]byte
	copy(sid[:], sidBytes)
	sess := h.relay.Lookup(sid)
	if isZero(sid[:]) || sess == nil || sess.ID() != sid {
		return nil, false
	}
	expOrigin := sess.HostOrigin()
	if h.role == RoleViewer {
		expOrigin = sess.ViewerOrigin()
	}
	if expOrigin != h.origin || sess.Admit(h.role, lane, ticketB64, sessionNow(sess)) != nil {
		return nil, false
	}
	if !h.relay.isCurrentSession(sid, sess) {
		sess.Disconnect(h.role, lane, sessionNow(sess))
		return nil, false
	}
	return sess, true
}

func isForbiddenProxyHeader(k string) bool {
	lk := strings.ToLower(k)
	switch lk {
	case "cookie", "cookie2", "set-cookie",
		"authorization", "proxy-authorization",
		"forwarded", "x-forwarded", "x-real-ip", "via",
		"x-client-ip", "true-client-ip", "cf-connecting-ip", "fastly-client-ip",
		"x-original-host", "x-original-url", "x-original-uri", "x-rewrite-url":
		return true
	}
	return strings.HasPrefix(lk, "x-forwarded-")
}

func isValidWebSocketKey(s string) bool {
	if len(s) != 24 {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(raw) == 16 && base64.StdEncoding.EncodeToString(raw) == s
}

func validateUpgradeRequest(r *http.Request, expectedHost, expectedOrigin string) (Lane, int) {
	if r.Method != http.MethodGet {
		return "", http.StatusMethodNotAllowed
	}
	host, port, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host == "" || port == "" {
		return "", http.StatusForbidden
	}
	if addr, err := netip.ParseAddr(host); err != nil || addr.Zone() != "" || !addr.Unmap().IsLoopback() {
		return "", http.StatusForbidden
	}
	if r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.Proto != "HTTP/1.1" {
		return "", http.StatusBadRequest
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 || len(r.Trailer) > 0 || (r.Body != nil && r.Body != http.NoBody) {
		return "", http.StatusBadRequest
	}
	if r.URL == nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawFragment != "" ||
		strings.Contains(r.RequestURI, "?") || strings.Contains(r.RequestURI, "#") {
		return "", http.StatusBadRequest
	}
	var lane Lane
	switch r.RequestURI {
	case PathControl:
		lane = LaneControl
	case PathMedia:
		lane = LaneMedia
	default:
		return "", http.StatusNotFound
	}
	if r.URL.Path != r.RequestURI || (r.URL.RawPath != "" && r.URL.RawPath != r.RequestURI) {
		return "", http.StatusBadRequest
	}
	if r.Host != expectedHost {
		return "", http.StatusForbidden
	}
	var (
		origins, hosts        int
		upgrades, connections int
		wsVersions, wsKeys    int
		badShape              bool
	)
	for k, vals := range r.Header {
		if isForbiddenProxyHeader(k) {
			return "", http.StatusForbidden
		}
		switch {
		case strings.EqualFold(k, "Origin"):
			if len(vals) != 1 || vals[0] != expectedOrigin {
				return "", http.StatusForbidden
			}
			origins++
		case strings.EqualFold(k, "Host"):
			if len(vals) != 1 || vals[0] != expectedHost {
				return "", http.StatusForbidden
			}
			hosts++
		case strings.EqualFold(k, "Upgrade"):
			upgrades++
			if len(vals) != 1 || !strings.EqualFold(vals[0], "websocket") {
				badShape = true
			}
		case strings.EqualFold(k, "Connection"):
			connections++
			if len(vals) != 1 || !strings.EqualFold(vals[0], "Upgrade") {
				badShape = true
			}
		case strings.EqualFold(k, "Sec-WebSocket-Version"):
			wsVersions++
			if len(vals) != 1 || vals[0] != "13" {
				badShape = true
			}
		case strings.EqualFold(k, "Sec-WebSocket-Key"):
			wsKeys++
			if len(vals) != 1 || !isValidWebSocketKey(vals[0]) {
				badShape = true
			}
		case strings.EqualFold(k, "Sec-WebSocket-Protocol"),
			strings.EqualFold(k, "Sec-WebSocket-Accept"),
			strings.EqualFold(k, "Content-Length"),
			strings.EqualFold(k, "Transfer-Encoding"),
			strings.EqualFold(k, "Trailer"),
			strings.EqualFold(k, "Expect"):
			badShape = true
		}
	}
	if origins != 1 || hosts > 1 {
		return "", http.StatusForbidden
	}
	if badShape || upgrades != 1 || connections != 1 || wsVersions != 1 || wsKeys != 1 {
		return "", http.StatusBadRequest
	}
	return lane, 0
}

type ctrlFrameKind uint8

const (
	ctrlFrameManifest ctrlFrameKind = iota
	ctrlFrameOrdinary
	ctrlFrameStop
	ctrlFrameEnded
)

type laneSocket interface {
	SetReadLimit(int64)
	Read(context.Context) (websocket.MessageType, []byte, error)
	Write(context.Context, websocket.MessageType, []byte) error
	CloseNow() error
}

type laneConn struct {
	conn            laneSocket
	paired          bool          // only negotiated on viewer control
	replyWake       chan struct{} // only the viewer media writer receives optional copies
	role            Role
	lane            Lane
	sendCh          chan []byte
	wakeCh          chan struct{}
	writerDone      chan struct{}
	ordinary        [][]byte
	manifestMsg     []byte
	stopMsg         []byte
	endedMsg        []byte
	preempted       bool
	sendClosed      bool
	aborted         bool
	maxInFrameBytes int
	maxOutQueueByte int64
	burstFrames     float64
	queuedBytes     atomic.Int64
	inFrames        atomic.Uint64
	inBytes         atomic.Uint64
	faulted         bool
}

func newLaneConn(conn laneSocket, role Role, lane Lane, limits payloadLimits) *laneConn {
	if lane == LaneControl {
		return &laneConn{
			conn: conn, role: role, lane: lane,
			wakeCh:          make(chan struct{}, 1),
			writerDone:      make(chan struct{}),
			ordinary:        make([][]byte, 0, ctrlQueueDepth),
			maxInFrameBytes: maxSignedEnvelopeBytes,
		}
	}
	maxIn, maxOut := MaxViewerMediaBytes, int64(maxViewerOutQueue)
	if role == RoleHost {
		maxIn, maxOut = MaxHostMediaBytes, int64(maxHostOutQueue)
	}
	lc := &laneConn{conn: conn, role: role, lane: lane, sendCh: make(chan []byte, limits.queuedFrames), maxInFrameBytes: maxIn, maxOutQueueByte: maxOut, burstFrames: limits.burstFrames}
	if role == RoleViewer {
		lc.replyWake = make(chan struct{}, 1)
	}
	return lc
}

func (lc *laneConn) signalWakeLocked() {
	if lc != nil && lc.wakeCh != nil {
		select {
		case lc.wakeCh <- struct{}{}:
		default:
		}
	}
}

func (lc *laneConn) enqueueOrdinaryLocked(msgs ...[]byte) bool {
	if lc == nil || lc.sendClosed || lc.aborted || lc.preempted {
		return false
	}
	if len(lc.ordinary)+len(msgs) > ctrlQueueDepth {
		return false
	}
	lc.ordinary = append(lc.ordinary, msgs...)
	lc.signalWakeLocked()
	return true
}

func (lc *laneConn) stageManifestLocked(msg []byte) bool {
	if lc == nil || lc.sendClosed || lc.aborted {
		return false
	}
	lc.manifestMsg = msg
	lc.signalWakeLocked()
	return true
}

func (lc *laneConn) preemptOrdinaryLocked() {
	if lc == nil {
		return
	}
	lc.preempted = true
	clear(lc.ordinary)
	lc.ordinary = lc.ordinary[:0]
	lc.signalWakeLocked()
}

func (lc *laneConn) stageStopLocked(msg []byte) bool {
	if lc == nil || lc.sendClosed || lc.aborted {
		return false
	}
	lc.preemptOrdinaryLocked()
	lc.stopMsg = msg
	lc.signalWakeLocked()
	return true
}

func (lc *laneConn) stageEndedLocked(msg []byte) bool {
	if lc == nil || lc.aborted {
		return false
	}
	lc.preemptOrdinaryLocked()
	lc.endedMsg = msg
	lc.sendClosed = true
	lc.signalWakeLocked()
	return true
}

func (lc *laneConn) closeSendLocked() {
	if lc == nil {
		return
	}
	if lc.lane == LaneControl {
		lc.sendClosed = true
		lc.signalWakeLocked()
		return
	}
	if !lc.sendClosed {
		lc.sendClosed = true
		close(lc.sendCh)
	}
}

func (lc *laneConn) abortSendLocked() {
	if lc == nil {
		return
	}
	lc.aborted = true
	if lc.lane == LaneControl {
		lc.preemptOrdinaryLocked()
		lc.manifestMsg, lc.stopMsg, lc.endedMsg = nil, nil, nil
	}
	lc.closeSendLocked()
}

func roleIdx(r Role) int {
	if r == RoleHost {
		return 1
	}
	return 0
}

type sessionHub struct {
	relay                      *Relay
	sess                       *Session
	mediaCtx, termCtx          context.Context
	mediaCancel, termCancel    context.CancelFunc
	forwarding                 atomic.Bool
	mu                         sync.Mutex
	lanes                      [2][2]*laneConn
	leased                     [2]bool
	activeLanes                int
	bootstrapped, manifestSent bool
	readySent, stopping        bool
	stopSent, terminal, closed bool
	reply                      []byte
	replyAt                    time.Time
}

// The next valid viewer response proves the previous reply got through.
// Keep only the latest pair, with at most one wake-up pending. Never sign
// again, issue a new nonce, retry a challenge or move an expiry here.
func (h *sessionHub) wakeDueReply() {
	if !h.forwarding.Load() {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.reply == nil || h.replyAt.IsZero() || h.stopping || h.closed ||
		h.now().Before(h.replyAt) {
		return
	}
	if media := h.lanes[roleIdx(RoleViewer)][1]; media != nil && !media.sendClosed {
		h.replyAt = time.Time{}
		select {
		case media.replyWake <- struct{}{}:
		default:
		}
	}
}

func (h *sessionHub) takeReply(lc *laneConn) []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.replyAt.IsZero() || h.stopping || h.closed || lc.sendClosed ||
		lc != h.lanes[roleIdx(RoleViewer)][1] {
		return nil
	}
	reply := h.reply
	h.reply = nil
	return reply
}

func (h *sessionHub) now() time.Time { return sessionNow(h.sess) }
func (h *sessionHub) isClosed() bool { h.mu.Lock(); c := h.closed; h.mu.Unlock(); return c }
func (h *sessionHub) isStopping() bool {
	h.mu.Lock()
	s := h.stopping || h.terminal
	h.mu.Unlock()
	return s
}
func (h *sessionHub) triggerStop(now time.Time) {
	_, _ = h.sess.Stop(now)
	h.syncState(now)
}

func (h *sessionHub) attach(lc *laneConn) bool {
	ri, li := roleIdx(lc.role), 0
	if lc.lane == LaneMedia {
		li = 1
	}
	h.mu.Lock()
	if h.closed || h.stopping || h.terminal || h.lanes[ri][li] != nil {
		h.mu.Unlock()
		return false
	}
	h.lanes[ri][li] = lc
	h.activeLanes++
	boot := !h.bootstrapped && h.lanes[0][0] != nil && h.lanes[0][1] != nil && h.lanes[1][0] != nil && h.lanes[1][1] != nil
	if boot {
		h.bootstrapped = true
	}
	h.mu.Unlock()
	if boot {
		h.bootstrapControl()
	}
	h.syncState(h.now())
	return true
}

func (h *sessionHub) detach(lc *laneConn) {
	h.mu.Lock()
	lc.abortSendLocked()
	if h.activeLanes > 0 {
		h.activeLanes--
	}
	cleanup := !h.closed && h.activeLanes == 0 && (h.terminal || h.stopping || h.relay.closed.Load())
	if cleanup {
		h.closed = true
	}
	h.mu.Unlock()
	if cleanup {
		h.finalizeHub()
	}
}

func (h *sessionHub) finalizeHub() {
	h.termCancel()
	h.mediaCancel()
	sid := h.sess.ID()
	h.relay.mu.Lock()
	if h.relay.hubs[sid] == h {
		delete(h.relay.hubs, sid)
	}
	if h.relay.sessions[sid] == h.sess {
		delete(h.relay.sessions, sid)
	}
	h.relay.mu.Unlock()
}

func (h *sessionHub) abortAll() {
	h.forwarding.Store(false)
	now := h.now()
	for _, r := range []Role{RoleHost, RoleViewer} {
		h.sess.Disconnect(r, LaneControl, now)
		h.sess.Disconnect(r, LaneMedia, now)
	}
	_, _ = h.sess.Stop(now)
	h.mu.Lock()
	h.forwarding.Store(false)
	h.stopping, h.terminal, h.closed = true, true, true
	lanes := h.lanes
	for r := 0; r < 2; r++ {
		lanes[r][0].abortSendLocked()
		lanes[r][1].abortSendLocked()
	}
	h.mu.Unlock()
	h.termCancel()
	h.mediaCancel()
	for r := 0; r < 2; r++ {
		for l := 0; l < 2; l++ {
			if lanes[r][l] != nil {
				_ = lanes[r][l].conn.CloseNow()
			}
		}
	}
}

func (h *sessionHub) bootstrapControl() {
	now := h.now()
	manifestWire, err := h.sess.SignedManifestBytes()
	vNonce, vErr := h.sess.IssueChallenge(RoleViewer, now)
	hNonce, hErr := h.sess.IssueChallenge(RoleHost, now)
	if err != nil || vErr != nil || hErr != nil {
		h.syncState(now)
		if !h.isStopping() {
			h.triggerStop(now)
		}
		return
	}
	vCh, hCh := challengeFrame(vNonce), challengeFrame(hNonce)
	var overflow bool
	h.mu.Lock()
	if !h.stopping && !h.terminal {
		h.manifestSent = true
		overflow = !h.lanes[0][0].stageManifestLocked(manifestWire) || !h.lanes[0][0].enqueueOrdinaryLocked(vCh) ||
			!h.lanes[1][0].stageManifestLocked(manifestWire) || !h.lanes[1][0].enqueueOrdinaryLocked(hCh)
	}
	h.mu.Unlock()
	if overflow {
		h.triggerStop(h.now())
	}
}

func (h *sessionHub) syncState(now time.Time) {
	st := h.sess.Status(now)
	if st.State == StateJoining || st.State == StateActive {
		if !st.ForwardingAllowed && h.forwarding.Load() {
			h.mu.Lock()
			stFresh := h.sess.Status(h.now())
			if stFresh.State == StateJoining || stFresh.State == StateActive {
				if !stFresh.ForwardingAllowed {
					h.forwarding.Store(false)
				}
				h.mu.Unlock()
				return
			}
			h.mu.Unlock()
			st = stFresh
		} else {
			return
		}
	}
	h.forwarding.Store(false)
	manifestWire, manErr := h.sess.SignedManifestBytes()
	stopWire, hasStop := h.sess.StopNotification()
	isTerm := st.State == StateStopped || st.State == StateExpired
	var endedWire []byte
	var hasEnded bool
	if isTerm {
		endedWire, hasEnded = h.sess.EndedNotification(now)
	}

	var (
		m0, m1                           *laneConn
		c1                               *laneConn
		cleanupNow                       bool
		dropHostUnconf, dropViewerUnconf bool
	)
	h.mu.Lock()
	h.forwarding.Store(false)
	h.stopping = true
	h.reply = nil
	m0, m1 = h.lanes[0][1], h.lanes[1][1]
	m0.closeSendLocked()
	m1.closeSendLocked()
	c0 := h.lanes[0][0]
	c1 = h.lanes[1][0]
	c0.preemptOrdinaryLocked()
	c1.preemptOrdinaryLocked()
	if !h.manifestSent && manErr == nil {
		h.manifestSent = true
		_ = c0.stageManifestLocked(manifestWire)
		_ = c1.stageManifestLocked(manifestWire)
	}
	if hasStop && !h.stopSent {
		h.stopSent = true
		if !c0.stageStopLocked(stopWire) && h.sess.payload == PayloadConsoleV3 && !isTerm {
			dropViewerUnconf = true
		}
		if !c1.stageStopLocked(stopWire) && !isTerm {
			dropHostUnconf = true
		}
	}
	if isTerm && !h.terminal {
		h.terminal = true
		if hasEnded {
			_ = c0.stageEndedLocked(endedWire)
			_ = c1.stageEndedLocked(endedWire)
		}
		c0.closeSendLocked()
		c1.closeSendLocked()
		if !h.closed && h.activeLanes == 0 {
			h.closed, cleanupNow = true, true
		}
	}
	h.mu.Unlock()

	// Revoke forwarding and cancel writes immediately. For FC03, leave the
	// inert media readers until terminal so a server-initiated media close
	// cannot race the signed Stop on the other socket.
	h.mediaCancel()
	for _, m := range []*laneConn{m0, m1} {
		if m != nil && (isTerm || h.sess.payload != PayloadConsoleV3) {
			_ = m.conn.CloseNow()
		}
	}
	if dropViewerUnconf {
		latest := h.now()
		h.sess.Disconnect(RoleViewer, LaneControl, latest)
		if c0 != nil {
			_ = c0.conn.CloseNow()
		}
		h.syncState(latest)
		return
	}
	if dropHostUnconf {
		latest := h.now()
		h.sess.Disconnect(RoleHost, LaneControl, latest)
		if c1 != nil {
			_ = c1.conn.CloseNow()
		}
		h.syncState(latest)
		return
	}
	if isTerm {
		h.termCancel()
	}
	if cleanupNow {
		h.finalizeHub()
	}
}

func (h *sessionHub) waitForTerminalControls(ctx context.Context) {
	if ctx.Err() != nil || !isSessionFinished(h.sess) {
		return
	}
	// A Stop result can become visible before its socket handler queues Ended.
	h.syncState(h.now())
	h.mu.Lock()
	var writers [2]<-chan struct{}
	for role := range writers {
		if lane := h.lanes[role][0]; lane != nil {
			writers[role] = lane.writerDone
		}
	}
	h.mu.Unlock()
	for _, writer := range writers {
		if writer == nil {
			continue
		}
		select {
		case <-writer:
		case <-ctx.Done():
			return
		}
	}
}

func (h *sessionHub) popCtrlFrame(lc *laneConn) ([]byte, ctrlFrameKind, bool, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if lc.aborted {
		return nil, 0, false, true
	}
	if lc.manifestMsg != nil {
		msg := lc.manifestMsg
		lc.manifestMsg = nil
		return msg, ctrlFrameManifest, false, false
	}
	if lc.stopMsg != nil {
		msg := lc.stopMsg
		lc.stopMsg = nil
		return msg, ctrlFrameStop, false, false
	}
	if lc.endedMsg != nil {
		msg := lc.endedMsg
		lc.endedMsg = nil
		return msg, ctrlFrameEnded, false, false
	}
	if len(lc.ordinary) > 0 {
		msg := lc.ordinary[0]
		lc.ordinary[0] = nil
		lc.ordinary = lc.ordinary[1:]
		if len(lc.ordinary) == 0 {
			lc.ordinary = lc.ordinary[:0]
		}
		return msg, ctrlFrameOrdinary, false, false
	}
	if lc.sendClosed {
		return nil, 0, false, true
	}
	return nil, 0, true, false
}

func (h *sessionHub) serveLane(lc *laneConn) {
	isCtrl := lc.lane == LaneControl
	laneCtx, msgType := h.mediaCtx, websocket.MessageBinary
	if isCtrl {
		laneCtx, msgType = h.relay.ctx, websocket.MessageText
	}
	readCtx := laneCtx
	directMedia := !isCtrl && h.sess.payload == PayloadConsoleV3
	if directMedia {
		readCtx = h.termCtx
	}
	lc.conn.SetReadLimit(int64(lc.maxInFrameBytes + 1))

	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		if isCtrl {
			defer close(lc.writerDone)
		}
		if !isCtrl {
			for {
				var msg []byte
				typ := msgType
				select {
				case <-lc.replyWake:
					msg = h.takeReply(lc)
					if msg == nil {
						continue
					}
					typ = websocket.MessageText
				case data, open := <-lc.sendCh:
					if !open {
						return
					}
					msg = data
					lc.queuedBytes.Add(-int64(len(msg)))
				}
				rem, ok := h.sess.mediaWriteBudget()
				if !h.forwarding.Load() || !ok {
					now := h.now()
					h.syncState(now)
					if !h.isStopping() {
						h.triggerStop(now)
					}
					return
				}
				if err := h.writeWithTimeout(laneCtx, lc.conn, typ, msg, rem); err != nil {
					now := h.now()
					h.syncState(now)
					if directMedia {
						if h.isStopping() {
							return
						}
						h.sess.Disconnect(lc.role, LaneMedia, now)
						h.syncState(now)
					} else if !h.isStopping() {
						h.triggerStop(now)
					}
					_ = lc.conn.CloseNow()
					return
				}
			}
		}
		for {
			msg, kind, wait, done := h.popCtrlFrame(lc)
			if done {
				break
			}
			if wait {
				select {
				case <-laneCtx.Done():
					_ = lc.conn.CloseNow()
					return
				case <-lc.wakeCh:
					continue
				}
			}
			rem, ok := h.sess.ctrlWriteBudget(kind, lc.role)
			if !ok {
				h.syncState(h.now())
				continue
			}
			if err := h.writeControl(laneCtx, lc.conn, msg, rem, kind); err != nil {
				h.mu.Lock()
				lc.abortSendLocked()
				h.mu.Unlock()
				now := h.now()
				if lc.role == RoleHost || h.sess.payload == PayloadConsoleV3 {
					h.sess.Disconnect(lc.role, LaneControl, now)
					h.syncState(now)
				} else {
					h.syncState(now)
					if !h.isStopping() {
						h.triggerStop(now)
					}
				}
				_ = lc.conn.CloseNow()
				return
			}
		}
		_ = lc.conn.CloseNow()
	}()

	frameLim, byteLim, maxFrames, maxBytes := laneRateLimits(lc)
	// Two Stop requests and two exact-length receipts get independent
	// capacity. Their existing state, role and signature checks still apply.
	stopSlots, receiptSlots := 2, 2
	abortConn := !isCtrl
	for {
		typ, raw, err := lc.conn.Read(readCtx)
		if err != nil {
			break
		}
		now := h.now()
		binaryProof := isCtrl && h.sess.payload == PayloadConsoleV3 && typ == websocket.MessageBinary
		reserved := false
		if isCtrl && h.sess.payload == PayloadConsoleV3 {
			switch {
			case binaryProof && len(raw) == 149 && receiptSlots > 0:
				reserved = true
				receiptSlots--
			case typ == websocket.MessageText && len(raw) <= 64 && stopSlots > 0 && isClientStopRequest(raw):
				reserved = true
				stopSlots--
			}
		}
		okFrame := (typ == msgType || binaryProof) && len(raw) >= 1 && len(raw) <= lc.maxInFrameBytes &&
			(reserved || lc.inFrames.Add(1) <= maxFrames && lc.inBytes.Add(uint64(len(raw))) <= maxBytes &&
				frameLim.allow(now, 1) && byteLim.allow(now, float64(len(raw))))
		if !okFrame {
			if isCtrl {
				if h.recordControlFault(lc, now) {
					abortConn = true
					break
				}
				continue
			}
			if h.sess.payload == PayloadConsoleV3 {
				h.sess.Disconnect(lc.role, LaneMedia, now)
				h.syncState(now)
			} else {
				h.triggerStop(now)
			}
			break
		}
		if isCtrl {
			if binaryProof {
				if err := h.sess.ConfirmDirectStop(lc.role, raw, now); err == ErrSessionNotStopping {
					h.sess.Disconnect(lc.role, LaneControl, now)
				}
				h.syncState(now)
				continue
			}
			if !h.handleControlFrame(lc, raw, now) {
				abortConn = true
				break
			}
		} else if !h.forwarding.Load() || !h.sess.CanForward(now) || !h.forwardMedia(lc.role, raw) {
			h.syncState(now)
			if directMedia {
				if h.isStopping() {
					continue
				} // discard a media record already in flight
				h.sess.Disconnect(lc.role, LaneMedia, now)
				h.syncState(now)
			} else if !h.isStopping() {
				h.triggerStop(now)
			}
			break
		}
	}
	now := h.now()
	h.sess.Disconnect(lc.role, lc.lane, now)
	h.syncState(now)
	h.mu.Lock()
	if abortConn {
		lc.abortSendLocked()
	} else {
		lc.closeSendLocked()
	}
	h.mu.Unlock()
	if abortConn {
		_ = lc.conn.CloseNow()
	}
	writerWG.Wait()
	_ = lc.conn.CloseNow()
}

func laneRateLimits(lc *laneConn) (rateBucket, rateBucket, uint64, uint64) {
	if lc.lane == LaneControl {
		return newRateBucket(ctrlBurstFrames, ctrlFramesPerSec), newRateBucket(ctrlBurstBytes, ctrlBytesPerSec), maxCtrlFrames, maxCtrlBytes
	}
	if lc.role == RoleHost {
		return newRateBucket(lc.burstFrames, mediaFramesPerSec), newRateBucket(hostBurstBytes, hostBytesPerSec), maxMediaFrames, maxMediaBytes
	}
	return newRateBucket(lc.burstFrames, mediaFramesPerSec), newRateBucket(viewerBurstBytes, viewerBytesPerSec), maxMediaFrames, maxMediaBytes
}

func (h *sessionHub) recordControlFault(lc *laneConn, now time.Time) bool {
	h.mu.Lock()
	abort := lc.faulted || h.stopping || h.terminal
	lc.faulted = true
	h.mu.Unlock()
	if h.sess.payload == PayloadConsoleV3 {
		h.sess.Disconnect(lc.role, LaneControl, now)
		h.syncState(now)
		return true
	}
	if !abort {
		h.triggerStop(now)
	}
	return abort
}

func (h *sessionHub) handleControlFrame(lc *laneConn, raw []byte, now time.Time) bool {
	st := h.sess.Status(now)
	if st.State == StateStopped || st.State == StateExpired {
		h.syncState(now)
		return true
	}
	if isClientStopRequest(raw) {
		h.triggerStop(now)
		return true
	}
	switch st.State {
	case StateJoining:
		return !h.recordControlFault(lc, now)
	case StateActive:
		leaseWire, err := h.sess.IssueLease(lc.role, raw, now)
		if err != nil {
			latestNow := h.now()
			stLatest := h.sess.Status(latestNow)
			switch stLatest.State {
			case StateStopped, StateExpired:
				h.syncState(latestNow)
				return true
			case StateStopping:
				h.syncState(latestNow)
				return h.handleStoppingControlFrame(lc, raw, latestNow)
			default:
				return !h.recordControlFault(lc, latestNow)
			}
		}
		nextNonce, chErr := h.sess.IssueChallenge(lc.role, h.now())
		if chErr != nil {
			latestNow := h.now()
			h.syncState(latestNow)
			if !h.isStopping() {
				h.triggerStop(latestNow)
			}
			return true
		}
		chWire := challengeFrame(nextNonce)
		var overflow bool
		h.mu.Lock()
		if !h.stopping && !h.terminal {
			if lc.paired && lc.role == RoleViewer && h.readySent {
				// An atomic pair cannot expose the next challenge twice when
				// the delayed original arrives after its identical copy.
				pair := bytes.Join([][]byte{[]byte("FR1"), leaseWire, chWire}, []byte{'\n'})
				overflow = !lc.enqueueOrdinaryLocked(pair)
				if !overflow {
					h.reply = pair
					h.replyAt = h.now().Add(400 * time.Millisecond)
				}
			} else {
				overflow = !lc.enqueueOrdinaryLocked(leaseWire, chWire)
			}
			if !overflow {
				h.leased[roleIdx(lc.role)] = true
				if !h.readySent && h.bootstrapped && h.leased[0] && h.leased[1] {
					if stNow := h.sess.Status(h.now()); stNow.ForwardingAllowed {
						if h.lanes[0][0].enqueueOrdinaryLocked(readyFrameBytes) && h.lanes[1][0].enqueueOrdinaryLocked(readyFrameBytes) {
							h.readySent = true
							h.forwarding.Store(true)
						} else {
							overflow = true
						}
					}
				}
			}
		}
		h.mu.Unlock()
		if overflow {
			h.forwarding.Store(false)
			h.triggerStop(h.now())
		}
		return true
	case StateStopping:
		return h.handleStoppingControlFrame(lc, raw, now)
	}
	return false
}

func (h *sessionHub) handleStoppingControlFrame(lc *laneConn, raw []byte, now time.Time) bool {
	if h.isBenignStoppingRenewal(lc, raw) {
		return true
	}
	if h.sess.payload == PayloadConsoleV3 || lc.role != RoleHost {
		return false
	}
	if _, err := h.sess.ConfirmStop(raw, now); err != nil {
		return false
	}
	h.syncState(now)
	return true
}

func (h *sessionHub) isBenignStoppingRenewal(lc *laneConn, raw []byte) bool {
	h.mu.Lock()
	faulted := lc.faulted
	h.mu.Unlock()
	if faulted {
		return false
	}
	pub := sessionRoleSignKey(h.sess, lc.role)
	if len(pub) == 0 {
		return false
	}
	body, err := VerifySigned(pub, raw)
	if err != nil {
		return false
	}
	ch, _, _, err := parseLeaseChallengeStrict(body)
	if err != nil || ch.Role != lc.role {
		return false
	}
	md, err := h.sess.ManifestDigestString()
	return err == nil && ch.Digest == md
}

func (h *sessionHub) forwardMedia(srcRole Role, payload []byte) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.readySent || h.stopping || h.terminal || !h.forwarding.Load() {
		return false
	}
	dst := h.lanes[1-roleIdx(srcRole)][1]
	sz := int64(len(payload))
	if dst == nil || dst.sendClosed || len(dst.sendCh) >= cap(dst.sendCh) || dst.queuedBytes.Load()+sz > dst.maxOutQueueByte {
		return false
	}
	dst.queuedBytes.Add(sz)
	dst.sendCh <- payload
	return true
}

// writeControl gives an ordinary frame the time that it has left. One that is still on its way when Stop begins gets no more of
// Stop's time than any ordinary write always had, so that a silent line cannot hold up the end.
func (h *sessionHub) writeControl(parent context.Context, conn laneSocket, payload []byte, timeout time.Duration, kind ctrlFrameKind) error {
	grace := writeTimeout
	if h.sess.payload == PayloadConsoleV3 && kind != ctrlFrameStop && kind != ctrlFrameEnded {
		grace = 250 * time.Millisecond
	}
	if timeout > grace {
		ctx, cancel := context.WithCancel(parent)
		defer cancel()
		defer context.AfterFunc(h.mediaCtx, func() { // Over as soon as Stop begins, or the session.
			left := time.NewTimer(grace)
			defer left.Stop()
			select {
			case <-left.C:
				cancel()
			case <-ctx.Done():
			}
		})()
		parent = ctx
	}
	typ := websocket.MessageText
	if h.sess.payload == PayloadConsoleV3 && bytes.HasPrefix(payload, []byte("FC03")) {
		typ = websocket.MessageBinary
	}
	return h.writeWithTimeout(parent, conn, typ, payload, timeout)
}

func (h *sessionHub) writeWithTimeout(parent context.Context, conn laneSocket, typ websocket.MessageType, payload []byte, timeout time.Duration) error {
	if err := parent.Err(); err != nil {
		return err
	}
	if timeout <= 0 {
		return context.DeadlineExceeded
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	return conn.Write(ctx, typ, payload)
}

func rejectSocket(conn *websocket.Conn) {
	if conn != nil {
		_ = conn.CloseNow()
	}
}

type rateBucket struct {
	tokens, maxTokens, perSec float64
	lastSample                time.Time
}

func newRateBucket(burst, perSec float64) rateBucket {
	return rateBucket{tokens: burst, maxTokens: burst, perSec: perSec}
}

func (b *rateBucket) allow(now time.Time, cost float64) bool {
	if !b.lastSample.IsZero() {
		if dt := now.Sub(b.lastSample).Seconds(); dt > 0 {
			b.tokens = min(b.maxTokens, b.tokens+dt*b.perSec)
		}
	}
	b.lastSample = now
	if b.tokens < cost {
		return false
	}
	b.tokens -= cost
	return true
}

func challengeFrame(nonce string) []byte {
	return []byte(`{"type":"challenge","nonce":"` + nonce + `"}`)
}

func isClientStopRequest(raw []byte) bool {
	if len(raw) > 64 {
		return false
	}
	fields, err := decodeStrictObject(raw, "type")
	if err != nil {
		return false
	}
	var typ string
	return unmarshalStrictString(fields["type"], &typ) == nil && typ == TypeClientStop
}

func sessionNow(s *Session) time.Time {
	if s == nil {
		return time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.observeTrustedLocked()
}

func (s *Session) mediaWriteBudget() (time.Duration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.observeTrustedLocked()
	s.advanceLocked(now)
	if s.state != StateActive || !s.allLanesAdmittedLocked() || !s.viewer.hasLease || !s.host.hasLease {
		return 0, false
	}
	deadline := minTime(s.hardExpiry, minTime(s.viewer.leaseExpiry, s.host.leaseExpiry))
	if s.hasGrantBound {
		deadline = minTime(deadline, s.grantExpiry)
	}
	if !s.direct.grant.IsZero() {
		deadline = minTime(deadline, s.direct.grant)
	}
	rem := deadline.Sub(now)
	if rem <= 0 {
		return 0, false
	}
	return min(s.limits.write, rem), true
}

func (s *Session) ctrlWriteBudget(kind ctrlFrameKind, role Role) (time.Duration, bool) {
	if kind == ctrlFrameEnded {
		if s.payload == PayloadConsoleV3 {
			s.mu.Lock()
			defer s.mu.Unlock()
			deadline := s.hardExpiry
			if !s.direct.start.IsZero() {
				deadline = minTime(deadline, s.direct.start.Add(8*time.Second))
			}
			remaining := deadline.Sub(s.observeTrustedLocked())
			return min(terminalWriteTimeout, remaining), remaining > 0
		}
		return terminalWriteTimeout, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.observeTrustedLocked()
	s.advanceLocked(now)
	if kind == ctrlFrameManifest && (s.state == StateStopped || s.state == StateExpired) {
		return terminalWriteTimeout, true
	}
	if kind == ctrlFrameStop && role == RoleViewer && s.state == StateStopped && s.stopConfirmed {
		// The viewer may still have the matching signed Stop queued when the
		// host confirms it. Preserve the original deadline and frame order.
		rem := minTime(s.stopDeadline, s.hardExpiry).Sub(now)
		if rem <= 0 {
			return 0, false
		}
		return min(terminalWriteTimeout, rem), true
	}
	if kind == ctrlFrameStop || (kind == ctrlFrameManifest && s.state == StateStopping) {
		if s.state != StateStopping {
			return 0, false
		}
		rem := minTime(s.stopDeadline, s.hardExpiry).Sub(now)
		if rem <= 0 {
			if kind == ctrlFrameManifest {
				return terminalWriteTimeout, true
			}
			return 0, false
		}
		return min(writeTimeout, rem), true
	}
	if s.state != StateJoining && s.state != StateActive {
		return 0, false
	}
	deadline := s.hardExpiry
	if s.hasGrantBound {
		deadline = minTime(deadline, s.grantExpiry)
	}
	if !s.bothLeasesIssuedLocked() {
		deadline = minTime(deadline, s.joinDeadline)
	}
	if s.manifestIssued {
		deadline = minTime(deadline, s.progressDeadline)
	}
	if s.viewer.hasLease {
		deadline = minTime(deadline, s.viewer.leaseExpiry)
	}
	if s.host.hasLease {
		deadline = minTime(deadline, s.host.leaseExpiry)
	}
	rem := deadline.Sub(now)
	if rem <= 0 {
		return 0, false
	}
	return min(s.limits.write, rem), true
}

func sessionRoleSignKey(s *Session, role Role) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, _ := s.rolePairLocked(role)
	if !rs.registered {
		return nil
	}
	return bytes.Clone(rs.sign[:])
}
