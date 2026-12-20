package tunnel

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// A real browser, this relay and the real Windows host program in one session, with the real encryption on both ends.
// lab/signin-proof/safety/run-interop.ps1 builds the parts and sets the paths. Everything stays on loopback.
func TestConsoleBrowser(t *testing.T) {
	host, browser := os.Getenv("FRONTERA_INTEROP_HOST"), os.Getenv("FRONTERA_INTEROP_BROWSER")
	if host == "" || browser == "" {
		t.Skip("skipping the browser test; use run-interop.ps1")
	}
	page, err := os.ReadFile(os.Getenv("FRONTERA_INTEROP_PAGE"))
	if err != nil {
		t.Fatalf("page: %v", err)
	}
	if path := os.Getenv("FRONTERA_LINE_PLAN"); path != "" {
		consoleBrowser(t, host, browser, page, "line", readLineRun(t, path))
		return
	}
	for _, how := range []string{"the computer stops", "the technician stops", "the browser disappears"} {
		t.Run(how, func(t *testing.T) { consoleBrowser(t, host, browser, page, how, nil) })
	}
}

func consoleBrowser(t *testing.T, hostPath, browserPath string, script []byte, how string, line *lineRun) {
	auth, err := NewAuthority()
	if err != nil {
		t.Fatal(err)
	}
	relay := NewRelay()
	defer relay.Close()
	var binding [32]byte
	_, _ = rand.Read(binding[:])

	viewerServer, hostServer := newLoopbackTLSServer(t), newLoopbackTLSServer(t)
	viewerHost, hostHost := viewerServer.Listener.Addr().String(), hostServer.Listener.Addr().String()
	kind := PayloadConsoleV2
	if line == nil && os.Getenv("FRONTERA_INTEROP_V3") == "1" {
		kind = PayloadConsoleV3
	}
	lifetime := 3 * time.Minute
	if line != nil {
		kind = line.Payload
		if line.Mode == "datagram" {
			line.openUDP(t)
		}
		viewerHost = line.connect(t, viewerServer)
		lifetime = 15 * time.Minute
	}
	viewerOrigin := "https://" + viewerHost
	const hostOrigin = "https://frontera-host.invalid"
	now := time.Now().UTC()
	sess, err := auth.NewSession(SessionConfig{Binding: binding, Purpose: PurposeStaff, Payload: kind, ViewerOrigin: viewerOrigin, HostOrigin: hostOrigin, HardExpiry: now.Add(lifetime)}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.Add(sess); err != nil {
		t.Fatal(err)
	}
	lanesOfViewer, err := NewHandler(HandlerConfig{Relay: relay, Role: RoleViewer, Host: viewerHost, Origin: viewerOrigin})
	if err != nil {
		t.Fatal(err)
	}
	lanesOfHost, err := NewHandler(HandlerConfig{Relay: relay, Role: RoleHost, Host: hostHost, Origin: hostOrigin})
	if err != nil {
		t.Fatal(err)
	}
	stop := func() { // As the broker does it, whoever asked.
		_, _ = sess.Stop(time.Now().UTC())
		relay.Remove(sess.ID())
	}

	words := make(chan string, 1000) // What both ends say, in order.
	say := func(who, line string) {
		select {
		case words <- who + " " + line:
		default:
		}
	}
	leave := make(chan struct{})
	mux := http.NewServeMux()
	if line != nil {
		line.routes(mux)
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!doctype html><canvas width=640 height=400></canvas><script src=/page.js></script>")
	})
	mux.HandleFunc("GET /page.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write(script)
	})
	mux.HandleFunc("POST /register", func(w http.ResponseWriter, r *http.Request) {
		var keys struct{ Kx, Sign string }
		if json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&keys) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		kx, err1 := decodeB64URLFixed(keys.Kx, 32)
		sign, err2 := decodeB64URLFixed(keys.Sign, 32)
		tickets, err3 := sess.Register(RoleViewer, kx, sign, time.Now().UTC())
		if err1 != nil || err2 != nil || err3 != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		writeJSON(w, map[string]any{
			"role": RoleViewer, "sid": sess.IDString(), "binding": encodeB64URL(binding[:]), "purpose": PurposeStaff, "payload": kind, "viewerOrigin": viewerOrigin, "hostOrigin": hostOrigin,
			"sourceOrigin": viewerOrigin, "socketTarget": "wss://" + viewerHost, "authorityPublicKey": encodeB64URL(auth.PublicKey()), "hardExpiryMs": sess.HardExpiry().UnixMilli(),
			"tickets": bootstrapTickets{Control: tickets.Control, Media: tickets.Media},
		})
	})
	mux.HandleFunc("POST /progress", func(w http.ResponseWriter, _ *http.Request) {
		if relay.Refresh(sess.ID(), time.Now().UTC()) != nil {
			w.WriteHeader(http.StatusConflict)
		}
	})
	mux.HandleFunc("POST /stop", func(http.ResponseWriter, *http.Request) { stop() })
	mux.HandleFunc("POST /say", func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		say("viewer", string(body))
	})
	mux.HandleFunc("GET /leave", func(_ http.ResponseWriter, r *http.Request) { // Answered when the technician should press Stop.
		select {
		case <-leave:
		case <-r.Context().Done():
		}
	})
	mux.Handle(PathControl, lanesOfViewer)
	mux.Handle(PathMedia, lanesOfViewer)
	viewerServer.Config.Handler, hostServer.Config.Handler = mux, lanesOfHost
	viewerServer.StartTLS()
	hostServer.StartTLS()
	defer func() {
		viewerServer.CloseClientConnections()
		hostServer.CloseClientConnections()
		viewerServer.Close()
		hostServer.Close()
	}()

	certificate := sha256.Sum256(hostServer.Certificate().Raw)
	key := sha256.Sum256(viewerServer.Certificate().RawSubjectPublicKeyInfo)
	// The restricted Windows fixture can pass bytes to the same loopback
	// TLS relay through the Go test adapter. It does not test WinHTTP.
	piped := line == nil && os.Getenv("FRONTERA_INTEROP_PIPE") == "1"
	peer := exec.Command(hostPath, hex.EncodeToString(certificate[:]))
	if kind == PayloadConsoleV3 {
		peer.Env = append(os.Environ(), "FRONTERA_TEST_V3=1")
	}
	if piped {
		t.Log("test socket adapter, no WinHTTP coverage")
		peer.Args = append(peer.Args, "interop-pipe")
	}
	if line != nil {
		peer.Args = append(peer.Args, line.Port)
		if line.udp != nil {
			peer.Env = append(peer.Env, fmt.Sprintf("FRONTERA_LINE_GATE=%d", line.udp.port(1)), fmt.Sprintf("FRONTERA_LINE_LISTEN=%d", line.udp.port(0)))
		}
		linePriority(peer)
	}
	toPeer, _ := peer.StdinPipe()
	var sending sync.Mutex
	tell := func(line string) {
		sending.Lock()
		defer sending.Unlock()
		_, _ = io.WriteString(toPeer, line+"\n")
	}
	fromPeer, _ := peer.StdoutPipe()
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	peerDone := make(chan error, 1)
	var reading sync.WaitGroup
	reading.Add(1)
	go func() {
		defer reading.Done()
		lines := bufio.NewScanner(fromPeer)
		lines.Buffer(nil, 1<<20)
		bridge := lineBridge{server: hostServer, tell: tell}
		defer bridge.close()
		for lines.Scan() {
			word := lines.Text()
			if line != nil && line.udp != nil && strings.HasPrefix(word, "line-bind ") {
				line.udp.bind(word)
				continue
			}
			if line != nil && line.Port == "line-pipe" && strings.HasPrefix(word, "picture ") {
				if !bridge.picture(word) {
					say("host", "failed lab picture")
				}
				continue
			}
			if (piped || (line != nil && line.Port == "line-pipe")) && strings.HasPrefix(word, "socket ") {
				if !bridge.forward(word) {
					say("host", "failed socket adapter")
				}
				continue
			}
			say("host", word)
		}
	}()
	go func() { reading.Wait(); peerDone <- peer.Wait() }()
	defer peer.Process.Kill()

	profile, err := os.MkdirTemp("", "frontera-interop-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(profile)
	chrome := exec.Command(browserPath, "--headless=new", "--user-data-dir="+profile, "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync", "--disable-background-networking",
		"--disable-component-update", "--ignore-certificate-errors-spki-list="+base64.StdEncoding.EncodeToString(key[:]), viewerOrigin+"/")
	if line != nil || piped {
		linePriority(chrome)
		if line != nil && line.udp != nil {
			chrome.Args = append(chrome.Args, "--force-webrtc-ip-handling-policy=default_public_interface_only")
		}
		chrome.Args = append(chrome.Args, "--disable-gpu", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "--no-proxy-server", "--disable-background-timer-throttling")
		if (line != nil && line.SingleProcess) || (piped && os.Getenv("FRONTERA_INTEROP_SHELL") == "1") {
			// Optional Chrome Headless Shell inside a restricted Windows job.
			// Keep the shell open on its own ephemeral loopback endpoint and
			// use the interpreter when optimizing JIT workers cannot start.
			chrome.Args = append(chrome.Args, "--single-process", "--in-process-gpu", "--disable-software-rasterizer", "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0")
			chrome.Args = append(chrome.Args, "--js-flags=--no-sparkplug --no-maglev --no-turbofan --no-wasm-tier-up")
		}
	}
	if err := chrome.Start(); err != nil {
		t.Fatal(err)
	}
	cd := make(chan struct{})
	go func() { _ = chrome.Wait(); close(cd) }()
	gone := sync.OnceFunc(func() { _ = chrome.Process.Kill(); <-cd })
	defer gone()

	deadline := time.After(90 * time.Second)
	colors, painted, typed := map[string][3]int{}, map[string]int{}, map[string]bool{}
	var heard []string
	var hostEnd, viewerEnd string
	next := func() string {
		select {
		case word := <-words:
			fields := strings.Fields(word)
			if len(fields) < 2 {
				t.Fatal("malformed fixture event")
			}
			if fields[1] != "keys" {
				heard = append(heard, word)
			}
			switch {
			case len(fields) == 6 && fields[1] == "screen":
				var c [3]int
				_, _ = fmt.Sscan(strings.Join(fields[3:], " "), &c[0], &c[1], &c[2])
				colors[fields[2]] = c
			case len(fields) == 6 && fields[1] == "painted":
				var c [3]int
				_, _ = fmt.Sscan(strings.Join(fields[3:], " "), &c[0], &c[1], &c[2])
				want, known := colors[fields[2]]
				for at := range c {
					if !known || c[at]-want[at] > 8 || want[at]-c[at] > 8 {
						t.Fatalf("the browser painted %v for screen %s, which shows %v", c, fields[2], want)
					}
				}
				painted[fields[2]]++
			case len(fields) >= 4 && fields[1] == "typed": // Every key of the browser, through every check up to the keyboard.
				if fields[3] != "right" || typed[fields[2]] {
					t.Fatalf("%s\n%s", word, strings.Join(heard, "\n"))
				}
				typed[fields[2]] = true
			case fields[1] == "failed":
				t.Fatalf("%s\n%s", word, strings.Join(heard, "\n"))
			case strings.HasPrefix(word, "host ended "):
				hostEnd = word
			case strings.HasPrefix(word, "viewer ended "):
				viewerEnd = word
			}
			return word
		case <-deadline:
			t.Fatalf("fixture timeout after %d events:\n%s", len(heard), strings.Join(heard, "\n"))
			return ""
		}
	}

	var kx, sign string
	for kx == "" {
		if fields := strings.Fields(next()); len(fields) == 4 && fields[1] == "keys" {
			kx, sign = fields[2], fields[3]
		}
	}
	kxRaw, _ := decodeB64URLFixed(kx, 32)
	signRaw, _ := decodeB64URLFixed(sign, 32)
	tickets, err := sess.Register(RoleHost, kxRaw, signRaw, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	tell(fmt.Sprintf("begin %s %s %s %d %s wss://%s %s %s", sess.IDString(), encodeB64URL(binding[:]), encodeB64URL(auth.PublicKey()), sess.HardExpiry().UnixMilli(), viewerOrigin, hostHost, tickets.Control, tickets.Media))
	if line != nil {
		line.measure(t, tell, words, peerDone, cd)
		return
	}

	for screen := 1; screen <= 6; screen++ { // Each new page is painted and typed on before Windows goes to the next.
		tell(fmt.Sprintf("show %d", screen))
		for before := len(painted); len(painted) == before || !typed[fmt.Sprint(screen)]; {
			next()
		}
	}
	began := time.Now() // A quiet screen, across several renewals of both leases.
	for time.Since(began) < 10*time.Second {
		next()
	}
	total := 0
	for _, number := range painted {
		total += number
	}
	if total-6 < 3 {
		t.Fatalf("a quiet screen is still refreshed: %d pictures", total)
	}

	switch how {
	case "the computer stops":
		tell("stop")
		stop()
	case "the technician stops":
		close(leave)
	case "the browser disappears":
		gone()
	}
	for !strings.HasSuffix(next(), "finished") {
	}
	// Confirmed means that the computer has signed that it let go of everything. It does that by itself when the browser is gone.
	for viewerEnd == "" && how != "the browser disappears" {
		next()
	}
	if kind == PayloadConsoleV3 && how == "the browser disappears" {
		if !strings.HasPrefix(hostEnd, "host ended signed unconfirmed ") {
			t.Fatalf("v3 must not confirm missing viewer evidence: %s", hostEnd)
		}
	} else if !strings.HasPrefix(hostEnd, "host ended signed confirmed") || (viewerEnd != "" && !strings.HasPrefix(viewerEnd, "viewer ended signed confirmed")) {
		t.Fatalf("a clean Stop is confirmed on both ends:\n%s\n%s", hostEnd, viewerEnd)
	}
	select {
	case err := <-peerDone:
		if err != nil {
			t.Fatalf("the host program: %v", err)
		}
	case <-deadline:
		t.Fatal("the host program does not end")
	}
	t.Logf("%d screens, %d pictures, typed on %d, %s", len(painted), total, len(typed), hostEnd)
}
