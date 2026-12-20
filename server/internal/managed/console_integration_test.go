package managed

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/tunnel"
	"github.com/coder/websocket"
)

// The whole chain on one isolated test machine: this broker and relay, the real viewer page in a real browser, and on the other side
// the Agent's own code with the real media service and screen helper. Only Milepost is played, as far as the Agent and the page need
// it. Everything stays on loopback. agent/FronteraTunnel.PeerFixture/IntegratedPlan.cs is the other half.
//
// FRONTERA_INTEGRATION names a folder with viewer.js and viewer.css. This writes root.cer, which the machine has to trust while the
// test runs, origin.json for the Agent's half, log.txt and the pictures of the page. It does what the lines of commands.txt say.
func TestConsoleIntegration(t *testing.T) {
	dir, browser := os.Getenv("FRONTERA_INTEGRATION"), os.Getenv("FRONTERA_INTEGRATION_BROWSER")
	if dir == "" || browser == "" {
		t.Skip("only for the isolated test machine")
	}
	w := newIntegration(t, dir, browser)
	defer w.close()
	w.commands()
}

const (
	integrationCandidate = "abababababababababababababababababababababababababababababababab"
	integrationReference = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
)

type integration struct {
	payload             string
	t                   *testing.T
	dir, browser        string
	broker              *StaffTunnelHandler
	relay               *tunnel.Relay
	scope               MilepostScope
	bearer, origin      string
	enrolled, gen       int64
	from, until         int64
	policy              string
	viewer, host        *httptest.Server
	began               time.Time
	mu                  sync.Mutex
	log                 *os.File
	handle, attempt     string // Of the page that is open.
	binding             string
	revision            uint64
	lastConsole, lastUI string
	page                *browserPage
	ways                map[string]*way // The technician's line and the PC's.
}

func newIntegration(t *testing.T, dir, browser string) *integration {
	t.Helper()
	log, err := os.Create(filepath.Join(dir, "log.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := &integration{t: t, dir: dir, browser: browser, scope: defaultTestScope(), began: time.Now(), log: log,
		ways: map[string]*way{"viewer": {silent: map[string]time.Time{}}, "pc": {silent: map[string]time.Time{}}}}
	w.payload = os.Getenv("FRONTERA_INTEGRATION_PAYLOAD")
	if w.payload == "" {
		w.payload = staffTunnelConsolePayload
	}
	if w.payload != staffTunnelConsolePayload && w.payload != string(tunnel.PayloadConsoleV3) {
		t.Fatal("unknown integration payload")
	}
	auth, err := tunnel.NewAuthority()
	if err != nil {
		t.Fatal(err)
	}
	w.relay = tunnel.NewRelay()
	certificate, raw := integrationCertificate(t)
	if err := os.WriteFile(filepath.Join(dir, "root.cer"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	server := func() *httptest.Server {
		made := httptest.NewUnstartedServer(nil)
		made.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
		return made
	}
	w.viewer, w.host = server(), server()
	viewerHost, hostHost := w.viewer.Listener.Addr().String(), w.host.Listener.Addr().String()
	w.origin = "https://" + viewerHost
	const hostOrigin = "https://frontera-host.invalid"
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	w.broker, err = NewStaffTunnelHandler(StaffTunnelConfig{Secret: hex.EncodeToString(secret), Scope: w.scope, Authority: auth, Relay: w.relay, ViewerOrigin: w.origin, HostOrigin: hostOrigin, HostSocketTarget: "wss://" + hostHost})
	if err != nil {
		t.Fatal(err)
	}
	lanesOfViewer, err1 := tunnel.NewHandler(tunnel.HandlerConfig{Relay: w.relay, Role: tunnel.RoleViewer, Host: viewerHost, Origin: w.origin})
	lanesOfHost, err2 := tunnel.NewHandler(tunnel.HandlerConfig{Relay: w.relay, Role: tunnel.RoleHost, Host: hostHost, Origin: hostOrigin})
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}

	bearer := make([]byte, 24)
	_, _ = rand.Read(bearer)
	w.bearer = hex.EncodeToString(bearer)
	w.approve()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /offer", w.offer)
	mux.HandleFunc("POST /api/frontera-v2.php", w.ways["pc"].calls(func(out http.ResponseWriter, r *http.Request) { w.device(out, r, hex.EncodeToString(secret)) }))
	mux.HandleFunc("GET /staff", func(out http.ResponseWriter, r *http.Request) { w.staffPage(out, hex.EncodeToString(secret)) })
	mux.HandleFunc("POST /frontera-v2.php", w.ways["viewer"].calls(func(out http.ResponseWriter, r *http.Request) { w.staffAction(out, r, hex.EncodeToString(secret)) }))
	for path, file := range map[string]string{"GET /frontera-v2-js.php": "viewer.js", "GET /frontera-v2-css.php": "viewer.css"} {
		content, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		kind := map[string]string{"viewer.js": "text/javascript", "viewer.css": "text/css"}[file]
		mux.HandleFunc(path, func(out http.ResponseWriter, _ *http.Request) {
			out.Header().Set("Content-Type", kind+"; charset=utf-8")
			_, _ = out.Write(content)
		})
	}
	mux.Handle(tunnel.PathControl, w.lane("viewer", lanesOfViewer))
	mux.Handle(tunnel.PathMedia, w.lane("viewer", lanesOfViewer))
	w.viewer.Config.Handler, w.host.Config.Handler = mux, w.lane("pc", lanesOfHost)
	w.viewer.StartTLS()
	w.host.StartTLS()
	about, _ := json.Marshal(map[string]any{"origin": w.origin, "bearer": w.bearer, "agent_id": w.scope.Destination.AgentID, "candidate": integrationCandidate})
	if err := os.WriteFile(filepath.Join(dir, "origin.json"), about, 0o600); err != nil {
		t.Fatal(err)
	}
	w.say("ready")
	go w.watch()
	return w
}

func (w *integration) close() {
	if w.page != nil {
		w.page.close()
	}
	w.viewer.CloseClientConnections()
	w.host.CloseClientConnections()
	w.viewer.Close()
	w.host.Close()
	_ = w.broker.Shutdown(context.Background())
	_ = w.relay.Close()
	w.say("end")
	_ = w.log.Close()
}

// watch says what the relay thinks of the session: when it changes, why it ends, and when a lease of either end has nearly run out.
func (w *integration) watch() {
	var sess *tunnel.Session
	var last tunnel.State
	low := false
	for ; ; time.Sleep(20 * time.Millisecond) {
		w.broker.mu.Lock()
		over := w.broker.closed
		if w.broker.attempt != nil && w.broker.attempt.sess != nil && w.broker.attempt.sess != sess {
			sess, last, low = w.broker.attempt.sess, "", false
		}
		w.broker.mu.Unlock()
		if over {
			return
		}
		if sess == nil {
			continue
		}
		now := time.Now()
		st := sess.Status(now)
		viewer, pc := st.ViewerLeaseExpires.Sub(now).Milliseconds(), st.HostLeaseExpires.Sub(now).Milliseconds()
		if st.State != last {
			last = st.State
			w.say(fmt.Sprintf("session is %v %s, viewer lease %d ms, pc lease %d ms", st.State, st.Reason, viewer, pc))
		}
		if now := st.State == tunnel.StateActive && (viewer < 900 || pc < 900); now != low {
			low = now
			w.say(fmt.Sprintf("leases low %v: viewer %d ms, pc %d ms, forwarding %v", low, viewer, pc, st.ForwardingAllowed))
		}
	}
}

// lane says when one of the four connections of a session ends, so that the first one can be told from the others.
func (w *integration) lane(end string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		began := time.Now()
		w.ways[end].socket(filepath.Base(r.URL.Path), next).ServeHTTP(out, r)
		w.say(fmt.Sprintf("lane of the %s over: %s after %d ms", end, filepath.Base(r.URL.Path), time.Since(began).Milliseconds()))
	})
}

func (w *integration) say(line string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, _ = fmt.Fprintf(w.log, "%d %s\n", time.Since(w.began).Milliseconds(), line)
}

// Milepost's part: the approval that was given in advance, and the two numbers that come from it and from the enrollment.
func (w *integration) approve() {
	number := func(text string) (int64, string) {
		digest := sha256.Sum256([]byte(text))
		return int64(binary.BigEndian.Uint64(digest[:8])>>4) + 1, hex.EncodeToString(digest[:])
	}
	d := w.scope.Destination
	bearer := sha256.Sum256([]byte(w.bearer))
	w.enrolled, _ = number(fmt.Sprintf("milepost-frontera-generation-v1\n%d\n%d\n%d\n%s", d.TenantID, d.ClientID, d.AgentID, hex.EncodeToString(bearer[:])))
	w.from, w.until = time.Now().Add(-time.Hour).Unix(), time.Now().Add(24*time.Hour).Unix()
	w.gen, w.policy = number(fmt.Sprintf("frontera-staff-policy-console-v1\n%d\n%d\n%d\n%d\n%d\n%s\nscreen_and_control\n%s\n%d\n%d\n%s\n%s",
		d.TenantID, d.ClientID, d.AgentID, w.enrolled, w.scope.StaffID, RoleTech, integrationReference, w.from, w.until, w.payload, integrationCandidate))
}

func (w *integration) offer(out http.ResponseWriter, _ *http.Request) {
	writeIntegrationJSON(out, http.StatusOK, map[string]any{"ok": true, "agent_id": w.scope.Destination.AgentID, "frontera": map[string]any{
		"contract": staffTunnelProtocol, "generation": w.gen, "ttl_seconds": 90, "payload": w.payload, "candidate_sha256": integrationCandidate,
	}})
}

// ask sends one request to the broker, as Milepost does over its private link.
func (w *integration) ask(secret string, fields map[string]any) map[string]any {
	d := w.scope.Destination
	fields["protocol"], fields["tenant_id"], fields["client_id"], fields["agent_id"] = staffTunnelProtocol, d.TenantID, d.ClientID, d.AgentID
	if _, named := fields["generation"]; !named {
		fields["generation"] = w.gen
	}
	body, _ := json.Marshal(fields)
	request := httptest.NewRequest(http.MethodPost, staffTunnelPath, bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+secret)
	request.Header.Set("Content-Type", "application/json")
	answer := httptest.NewRecorder()
	w.broker.ServeHTTP(answer, request)
	reply := map[string]any{}
	decoder := json.NewDecoder(answer.Body)
	decoder.UseNumber()
	if answer.Code != http.StatusOK || decoder.Decode(&reply) != nil {
		return map[string]any{"protocol": staffTunnelProtocol, "state": "unavailable"}
	}
	return reply
}

func (w *integration) device(out http.ResponseWriter, r *http.Request, secret string) {
	fields := map[string]any{}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 8192))
	decoder.UseNumber()
	if r.Header.Get("Authorization") != "Bearer "+w.bearer || decoder.Decode(&fields) != nil {
		out.WriteHeader(http.StatusUnauthorized)
		return
	}
	if fields["op"] == "poll" {
		if told := fmt.Sprint(fields["console_state"]); told != w.lastConsole {
			w.lastConsole = told
			w.say("pc " + told)
		}
	}
	if op, _ := fields["op"].(string); !staffTunnelLeaseDeviceOp(op) { // Milepost knows for whom the session is. The PC does not say it.
		fields["user_id"], fields["role"] = int64(w.scope.StaffID), string(RoleTech)
	}
	reply := w.ask(secret, fields)
	if reply["state"] == "launch" && r.Header.Get("X-Frontera-Support") == "v1" {
		binding := sha256.Sum256([]byte(fmt.Sprintf("frontera-staff-launch-v1\n%s\n%s\n%s", w.policy, reply["attempt"], reply["challenge"])))
		reply["support"] = map[string]any{"scope": "screen_and_control", "enrollment_generation": w.enrolled, "reference_hash": integrationReference, "valid_from": w.from,
			"expires_at": w.until, "binding": hex.EncodeToString(binding[:]), "payload": w.payload, "candidate_sha256": integrationCandidate}
	}
	if reply["state"] == "unavailable" {
		w.say(fmt.Sprintf("pc's %v refused", fields["op"]))
	}
	writeIntegrationJSON(out, http.StatusOK, reply)
}

func (w *integration) staff(op string, more map[string]any) map[string]any {
	fields := map[string]any{"op": op, "user_id": int64(w.scope.StaffID), "role": string(RoleTech)}
	for name, value := range more {
		fields[name] = value
	}
	return fields
}

func (w *integration) staffPage(out http.ResponseWriter, secret string) {
	status := w.ask(secret, w.staff("status", nil))
	if status["state"] != "ready" {
		w.say(fmt.Sprintf("page not ready: %v", status["console_state"]))
		out.WriteHeader(http.StatusConflict)
		return
	}
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	revision, _ := strconv.ParseUint(fmt.Sprint(status["admission_revision"]), 10, 64)
	w.mu.Lock()
	w.handle, w.binding, w.revision, w.attempt = hex.EncodeToString(raw), fmt.Sprint(status["binding"]), revision, ""
	handle := w.handle
	w.mu.Unlock()
	// The markup of portal/public/frontera-v2.php.
	mark := "console"
	if w.payload == string(tunnel.PayloadConsoleV3) {
		mark = w.payload
	}
	out.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(out, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Frontera</title>
<link rel="stylesheet" href="/frontera-v2-css.php"><script src="/frontera-v2-js.php" defer></script></head><body><main id="ft-root" data-payload="%s"><header><div>
<h1 id="ft-device">Test computer</h1><p id="ft-status" role="status">Preparing the Frontera viewer.</p></div><div><button type="button" id="ft-fullscreen" disabled>Fullscreen</button>
<form method="post" action="/frontera-v2.php" id="ft-form"><input type="hidden" name="csrf" value="synthetic"><input type="hidden" name="handle" value="%s">
<button type="submit" id="ft-stop" name="action" value="stop">Stop</button></form><a id="ft-back" href="/agent.php?id=33">Back to computer</a></div></header>
<canvas id="ft-screen" tabindex="0" hidden></canvas></main></body></html>`, mark, handle)
}

func (w *integration) staffAction(out http.ResponseWriter, r *http.Request, secret string) {
	unavailable := func() {
		writeIntegrationJSON(out, http.StatusServiceUnavailable, map[string]any{"state": "unavailable"})
	}
	if r.ParseForm() != nil {
		unavailable()
		return
	}
	action := r.PostForm.Get("action")
	w.mu.Lock()
	known, attempt, binding, revision := r.PostForm.Get("handle") == w.handle && w.handle != "", w.attempt, w.binding, w.revision
	w.mu.Unlock()
	if !known || (action != "stop" && r.PostForm.Get("payload") != w.payload) {
		unavailable()
		return
	}
	same := map[string]any{"binding": binding, "attempt": attempt, "payload": w.payload}
	switch action {
	case "connect":
		reply := w.ask(secret, w.staff("connect", map[string]any{"binding": binding, "payload": w.payload, "admission_revision": revision}))
		if reply["state"] != "pending" {
			w.say("connect refused")
			unavailable()
			return
		}
		w.mu.Lock()
		w.attempt = fmt.Sprint(reply["attempt"])
		w.mu.Unlock()
		writeIntegrationJSON(out, http.StatusAccepted, map[string]any{"state": "pending"})
	case "progress":
		reply := w.ask(secret, w.staff("progress", same))
		switch reply["state"] {
		case "pending":
			writeIntegrationJSON(out, http.StatusAccepted, map[string]any{"state": "pending"})
		case "authorized":
			writeIntegrationJSON(out, http.StatusOK, map[string]any{"state": "authorized"})
		default:
			unavailable()
		}
	case "viewer":
		same["kx"], same["sign"] = r.PostForm.Get("kx"), r.PostForm.Get("sign")
		reply := w.ask(secret, w.staff("viewer", same))
		if reply["state"] != "connected" {
			w.say("viewer refused")
			unavailable()
			return
		}
		writeIntegrationJSON(out, http.StatusOK, map[string]any{"state": "connected", "bootstrap": reply["bootstrap"]})
	case "stop":
		if attempt == "" {
			writeIntegrationJSON(out, http.StatusOK, map[string]any{"state": "stopped"})
			return
		}
		delete(same, "payload")
		reply := w.ask(secret, w.staff("stop", same))
		w.say(fmt.Sprintf("broker says %v", reply["state"]))
		code := http.StatusOK
		if reply["state"] != "stopped" && reply["state"] != "stop_confirmed" {
			code = http.StatusServiceUnavailable
		}
		writeIntegrationJSON(out, code, map[string]any{"state": reply["state"]})
	default:
		unavailable()
	}
}

func writeIntegrationJSON(out http.ResponseWriter, code int, body any) {
	out.Header().Set("Content-Type", "application/json; charset=utf-8")
	out.WriteHeader(code)
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(body)
}

// ---- what the technician does

func (w *integration) commands() {
	over := make(chan struct{})
	defer close(over)
	go w.follow("line.txt", over, nil) // What happens to the lines does not wait until a text is typed to its end.
	w.follow("commands.txt", over, func() {
		if w.page != nil {
			if text, err := w.page.text("document.getElementById('ft-status')?.textContent ?? ''"); err == nil && text != w.lastUI {
				w.lastUI = text
				w.say("page: " + text)
			}
		}
	})
}

// follow does what is written into a file, line after line, until it says "quit" or the test is over.
func (w *integration) follow(file string, over chan struct{}, look func()) {
	path, done := filepath.Join(w.dir, file), 0
	for end := time.Now().Add(time.Hour); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		select {
		case <-over:
			return
		default:
		}
		if look != nil {
			look()
		}
		content, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
		for ; done < len(lines)-1; done++ { // The last one may still be being written.
			line := strings.TrimSpace(lines[done])
			if line == "quit" {
				return
			}
			if line == "" {
				continue
			}
			word, rest, _ := strings.Cut(line, " ")
			if err := w.command(word, rest); err != nil {
				w.say("FAILED " + word + ": " + err.Error())
			} else if look != nil {
				w.say("did " + strconv.Itoa(done+1) + " " + word)
			} else {
				w.say("line: " + line)
			}
		}
	}
}

// The line can be changed at any time: "freeze viewer all 6000", "freeze pc media 6000", "delay viewer 25", "late viewer 1000 3000",
// "limit pc 20000". Times are in milliseconds.
func (w *integration) command(word, rest string) error {
	switch word {
	case "freeze", "delay", "late", "limit":
		end, rest, _ := strings.Cut(rest, " ")
		if w.ways[end] == nil {
			return errors.New("there is no such end")
		}
		return w.ways[end].command(word, rest)
	}
	if word == "open" {
		if w.page != nil {
			w.page.close()
		}
		page, err := openBrowserPage(w.browser, w.origin+"/staff")
		w.page = page
		return err
	}
	if w.page == nil {
		return errors.New("no page is open")
	}
	switch word {
	case "shot":
		picture, err := w.page.picture()
		if err == nil {
			err = os.WriteFile(filepath.Join(w.dir, filepath.Base(rest)+".png"), picture, 0o600)
		}
		return err
	case "canvas": // The remote picture itself, pixel for pixel, to be compared with what the PC really shows.
		data, err := w.page.text("document.getElementById('ft-screen').toDataURL('image/png')")
		if err != nil {
			return err
		}
		picture, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(data, "data:image/png;base64,"))
		if err == nil {
			err = os.WriteFile(filepath.Join(w.dir, filepath.Base(rest)+".png"), picture, 0o600)
		}
		return err
	case "click": // In thousandths of the remote picture.
		var x, y float64
		if _, err := fmt.Sscan(rest, &x, &y); err != nil {
			return err
		}
		return w.page.click("ft-screen", x/1000, y/1000)
	case "stop":
		return w.page.click("ft-stop", 0.5, 0.5)
	case "key":
		return w.page.key(rest)
	case "type", "typefile": // What is typed is never written down.
		text := rest
		if word == "typefile" {
			content, err := os.ReadFile(rest)
			if err != nil {
				return errors.New("nothing to type")
			}
			text = strings.TrimRight(string(content), "\r\n")
		}
		for _, letter := range text {
			if err := w.page.letter(letter); err != nil {
				return errors.New("not typed")
			}
			time.Sleep(60 * time.Millisecond)
		}
		return nil
	case "hold", "let", "drag": // "hold key ArrowDown", "let key ArrowDown", "hold mouse 500 400", "drag mouse 520 410", "let mouse 520 410".
		what, rest, _ := strings.Cut(rest, " ")
		if what == "key" {
			return w.page.half(rest, word == "hold")
		}
		var x, y float64
		if _, err := fmt.Sscan(rest, &x, &y); err != nil || what != "mouse" {
			return errors.New("a key or a place is missing")
		}
		return w.page.mouse("ft-screen", x/1000, y/1000, map[string]string{"hold": "mousePressed", "let": "mouseReleased", "drag": "mouseMoved"}[word])
	case "blur":
		_, err := w.page.text("document.activeElement.blur(), ''")
		return err
	case "leave":
		w.page.close()
		w.page = nil
		return nil
	}
	return errors.New("unknown")
}

// One page of a browser without a window, through its own debugging connection. Real key and mouse events, as from a person.
type browserPage struct {
	process *exec.Cmd
	profile string
	conn    *websocket.Conn
	next    int
}

func openBrowserPage(path, address string) (*browserPage, error) {
	profile, err := os.MkdirTemp("", "frontera-integration-")
	if err != nil {
		return nil, err
	}
	p := &browserPage{profile: profile, process: exec.Command(path, "--headless=new", "--no-sandbox", "--remote-debugging-port=0", "--user-data-dir="+profile, "--window-size=1400,950", "--no-first-run",
		"--no-default-browser-check", "--disable-extensions", "--disable-sync", "--disable-background-networking", "--disable-component-update", "about:blank")}
	if err := p.process.Start(); err != nil {
		return nil, err
	}
	for until := time.Now().Add(20 * time.Second); time.Now().Before(until); time.Sleep(100 * time.Millisecond) {
		raw, err := os.ReadFile(filepath.Join(profile, "DevToolsActivePort"))
		if err != nil {
			continue
		}
		port, _, _ := strings.Cut(string(raw), "\n")
		reply, err := http.Get("http://127.0.0.1:" + strings.TrimSpace(port) + "/json/list")
		if err != nil {
			continue
		}
		var pages []struct {
			Type string `json:"type"`
			Wire string `json:"webSocketDebuggerUrl"`
		}
		err = json.NewDecoder(reply.Body).Decode(&pages)
		reply.Body.Close()
		for _, page := range pages {
			if err != nil || page.Type != "page" {
				continue
			}
			conn, _, err := websocket.Dial(context.Background(), page.Wire, nil)
			if err != nil {
				break
			}
			conn.SetReadLimit(64 << 20)
			p.conn = conn
			_, err = p.call("Page.navigate", map[string]any{"url": address})
			return p, err
		}
	}
	p.close()
	return nil, errors.New("the browser does not answer")
}

func (p *browserPage) close() {
	if p == nil {
		return
	}
	if p.conn != nil {
		_ = p.conn.CloseNow()
	}
	_ = p.process.Process.Kill()
	_ = p.process.Wait()
	_ = os.RemoveAll(p.profile)
}

func (p *browserPage) call(method string, params any) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p.next++
	body, _ := json.Marshal(map[string]any{"id": p.next, "method": method, "params": params})
	if err := p.conn.Write(ctx, websocket.MessageText, body); err != nil {
		return nil, err
	}
	for {
		_, raw, err := p.conn.Read(ctx)
		if err != nil {
			return nil, err
		}
		var reply struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal(raw, &reply) != nil || reply.ID != p.next {
			continue
		}
		if reply.Error != nil {
			return nil, errors.New(method + " refused")
		}
		return reply.Result, nil
	}
}

func (p *browserPage) text(expression string) (string, error) {
	raw, err := p.call("Runtime.evaluate", map[string]any{"expression": expression, "returnByValue": true})
	if err != nil {
		return "", err
	}
	var reply struct {
		Result struct {
			Value any `json:"value"`
		} `json:"result"`
	}
	_ = json.Unmarshal(raw, &reply)
	return fmt.Sprint(reply.Result.Value), nil
}

func (p *browserPage) picture() ([]byte, error) {
	raw, err := p.call("Page.captureScreenshot", map[string]any{"format": "png"})
	if err != nil {
		return nil, err
	}
	var reply struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(reply.Data)
}

func (p *browserPage) click(id string, x, y float64) error {
	for _, kind := range []string{"mouseMoved", "mousePressed", "mouseReleased"} {
		if err := p.mouse(id, x, y, kind); err != nil {
			return err
		}
		time.Sleep(60 * time.Millisecond)
	}
	return nil
}

func (p *browserPage) mouse(id string, x, y float64, kind string) error {
	where, err := p.text("(() => { const r = document.getElementById('" + id + "').getBoundingClientRect(); return [r.left, r.top, r.width, r.height].join(' '); })()")
	if err != nil {
		return err
	}
	var left, top, width, height float64
	if _, err := fmt.Sscan(where, &left, &top, &width, &height); err != nil || width == 0 {
		return errors.New("it is not on the page")
	}
	event := map[string]any{"type": kind, "x": left + x*width, "y": top + y*height}
	if kind != "mouseMoved" {
		event["button"], event["clickCount"] = "left", 1
	}
	_, err = p.call("Input.dispatchMouseEvent", event)
	return err
}

// half presses a named key or a small letter, or lets go of it.
func (p *browserPage) half(name string, down bool) error {
	code, text := integrationKeys[name], ""
	if len(name) == 1 && name[0] >= 'a' && name[0] <= 'z' {
		code, text = int(name[0])-32, name
	}
	if code == 0 {
		return errors.New("unknown key")
	}
	event := map[string]any{"type": "keyUp", "key": name, "windowsVirtualKeyCode": code}
	if down {
		event["type"] = "keyDown"
		if text != "" {
			event["text"] = text
		}
	}
	_, err := p.call("Input.dispatchKeyEvent", event)
	return err
}

var integrationKeys = map[string]int{"Enter": 13, "Escape": 27, "Backspace": 8, "Tab": 9, "ArrowLeft": 37, "ArrowUp": 38, "ArrowRight": 39, "ArrowDown": 40, "Delete": 46, "Home": 36, "End": 35, "Space": 32}

func (p *browserPage) key(name string) error {
	code, known := integrationKeys[name]
	if !known {
		return errors.New("unknown key")
	}
	key, text := name, ""
	switch name {
	case "Enter":
		text = "\r"
	case "Space":
		key, text = " ", " "
	}
	return p.press(key, name, text, code, 0)
}

// letter types one character of a US keyboard.
func (p *browserPage) letter(letter rune) error {
	const plain, shifted = "`1234567890-=[]\\;',./", "~!@#$%^&*()_+{}|:\"<>?"
	code, shift := 0, 0
	switch {
	case letter >= 'a' && letter <= 'z':
		code = int(letter) - 32
	case letter >= 'A' && letter <= 'Z':
		code, shift = int(letter), 8
	case letter == ' ':
		code = 32
	default:
		at := strings.IndexRune(plain, letter)
		if at < 0 {
			at, shift = strings.IndexRune(shifted, letter), 8
		}
		if at < 0 {
			return errors.New("not on this keyboard")
		}
		code = []int{192, 49, 50, 51, 52, 53, 54, 55, 56, 57, 48, 189, 187, 219, 221, 220, 186, 222, 188, 190, 191}[at]
	}
	return p.press(string(letter), "", string(letter), code, shift)
}

func (p *browserPage) press(key, position, text string, code, shift int) error {
	for _, kind := range []string{"keyDown", "keyUp"} {
		event := map[string]any{"type": kind, "key": key, "code": position, "windowsVirtualKeyCode": code, "modifiers": shift}
		if kind == "keyDown" && text != "" {
			event["text"] = text
		}
		if _, err := p.call("Input.dispatchKeyEvent", event); err != nil {
			return err
		}
	}
	return nil
}

// A certificate of its own for each run. It is only good for this address and for three hours.
func integrationCertificate(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Frontera integration test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(3 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}, raw
}
