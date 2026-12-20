package tunnel

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

var linePriority = func(*exec.Cmd) {}

// A prerecorded timeline shared by every viewer-side socket, including progress.
// The forward and return paths have different delays, retransmissions and rates.
type lineSlot struct {
	At           int64
	Delay, Retry [2]int64
	UDPDelay     []int64
	Loss         []float64
}

type lineRun struct {
	Payload         Payload
	Port            string
	SingleProcess   bool
	Mode            string
	Seed            int64
	Duration, Cycle int64
	Kbps            [2]int64
	Slots           []lineSlot
	CutAt           int64
	RestoreAt       int64
	StopAt          int64
	udp             *liveLine

	mu     sync.Mutex
	start  time.Time
	free   [2]time.Time
	ready  chan int64
	result chan json.RawMessage
}

func readLineRun(t *testing.T, path string) *lineRun {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r := &lineRun{ready: make(chan int64, 1), result: make(chan json.RawMessage, 1)}
	if err := json.Unmarshal(data, r); err != nil {
		t.Fatal(err)
	}
	if r.Payload == "" {
		r.Payload = PayloadConsoleV2
	}
	if r.Payload != PayloadConsoleV2 && r.Payload != PayloadConsoleV3 {
		t.Fatal("unknown console line payload")
	}
	if r.Port == "" {
		r.Port = "line"
	}
	if r.Port != "line" && r.Port != "line-pipe" {
		t.Fatal("unknown host socket port")
	}
	if r.Duration < 1000 || r.Duration > 600000 || r.Cycle <= 0 || len(r.Slots) == 0 || r.Slots[0].At != 0 ||
		r.Kbps[0] <= 0 || r.Kbps[1] <= 0 || (r.Mode != "ordered" && r.Mode != "datagram" && r.Mode != "netem") ||
		(r.CutAt != 0 && (r.Mode != "datagram" || r.CutAt < 0 || r.CutAt >= r.Duration)) ||
		(r.RestoreAt != 0 && (r.CutAt == 0 || r.RestoreAt <= r.CutAt || r.RestoreAt >= r.Duration)) ||
		(r.StopAt != 0 && (r.StopAt < 1000 || r.StopAt+8000 > r.Duration)) {
		t.Fatal("invalid line plan")
	}
	return r
}

// Used in the Linux stand-in and optionally when WinHTTP cannot initialize
// Schannel. Dial only the actual loopback test server, with its pinned client.
type lineBridge struct {
	server *httptest.Server
	tell   func(string)
	conns  [2]*websocket.Conn
}

func (b *lineBridge) close() {
	for _, c := range b.conns {
		if c != nil {
			_ = c.CloseNow()
		}
	}
}

// Only the portable lab stand-in requests these. Whole pictures, same visual
// clock and synthetic scrolling rows as line_desktop.hpp, no Windows encoder.
func (b *lineBridge) picture(word string) bool {
	var tick int
	if _, err := fmt.Sscanf(word, "picture %d", &tick); err != nil || tick < 0 || tick >= 1<<16 {
		return false
	}
	im := image.NewGray(image.Rect(0, 0, 640, 400))
	for y := 0; y < 400; y++ {
		row := y + tick*2
		for x := 0; x < 640; x++ {
			var value byte = 245
			switch {
			case y < 64:
				value = 16
				if tick&(1<<(x/40)) != 0 {
					value = 240
				}
			case row%24 < 10 && x > 24 && x < 320+(row/24*127)%288 && x%36 < 29:
				value = 50
			case y >= 160 && y < 184:
				value = 178
			}
			im.Pix[im.PixOffset(x, y)] = value
		}
	}
	var buf bytes.Buffer
	if jpeg.Encode(&buf, im, &jpeg.Options{Quality: 60}) != nil || buf.Len() > 31000 {
		return false
	}
	b.tell("picture " + base64.RawURLEncoding.EncodeToString(buf.Bytes()))
	return true
}

func (b *lineBridge) forward(word string) bool {
	f := strings.Fields(word)
	if len(f) < 3 || (f[1] != "0" && f[1] != "1") {
		return false
	}
	i := int(f[1][0] - '0')
	prefix := "socket " + f[1] + " "
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if f[2] == "open" {
		if b.conns[i] != nil {
			return false
		}
		url := "wss://" + b.server.Listener.Addr().String() + [2]string{PathControl, PathMedia}[i]
		c, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: b.server.Client(), HTTPHeader: http.Header{"Origin": {"https://frontera-host.invalid"}}})
		if err != nil {
			return false
		}
		b.conns[i] = c
		c.SetReadLimit(1 << 20)
		b.tell(prefix + "open")
		go func() {
			for {
				kind, data, err := c.Read(context.Background())
				if err != nil {
					b.tell(prefix + "close")
					return
				}
				op := "binary "
				if kind == websocket.MessageText {
					op = "text "
				}
				b.tell(prefix + op + base64.RawURLEncoding.EncodeToString(data))
			}
		}()
		return true
	}
	c := b.conns[i]
	if c == nil {
		return false
	}
	if f[2] == "close" {
		_ = c.CloseNow()
		return true
	}
	if len(f) != 4 {
		return false
	}
	data, err := base64.RawURLEncoding.DecodeString(f[3])
	if err != nil {
		return false
	}
	op := websocket.MessageBinary
	if f[2] == "text" {
		op = websocket.MessageText
	}
	if c.Write(ctx, op, data) != nil {
		b.tell(prefix + "close")
		return true
	}
	b.tell(fmt.Sprintf("%ssent %d", prefix, len(data)))
	return true
}

func (r *lineRun) routes(m *http.ServeMux) {
	if r.udp != nil {
		m.HandleFunc("POST /line-udp", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, map[string]int{"listen": r.udp.port(0), "gate": r.udp.port(1), "stun": r.udp.port(2), "attempts": int(r.udp.limit)})
		})
	}
	m.HandleFunc("POST /ready", func(w http.ResponseWriter, _ *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if !r.start.IsZero() {
			w.WriteHeader(409)
			return
		}
		r.start = time.Now().Add(time.Second)
		start := r.start.UnixMilli()
		if r.Mode == "netem" {
			fmt.Println("NETEM_START", start)
		}
		r.ready <- start
		writeJSON(w, map[string]int64{"start": start, "duration": r.Duration, "stopAt": r.StopAt})
	})
	m.HandleFunc("POST /result", func(w http.ResponseWriter, q *http.Request) {
		data, err := io.ReadAll(io.LimitReader(q.Body, 1<<20))
		if err != nil || !json.Valid(data) {
			w.WriteHeader(400)
			return
		}
		select {
		case r.result <- data:
		default:
			w.WriteHeader(409)
		}
	})
}

// Shape before TLS. Keep the real network connections, their deadlines and
// WebSocket framing intact. Only the two private loopback endpoints ever dial.
func (r *lineRun) connect(t *testing.T, s *httptest.Server) string {
	if r.Mode == "netem" {
		ln, err := net.Listen("tcp4", "127.0.0.1:28877") // only inside the lab's private netns
		if err != nil {
			t.Fatal(err)
		}
		_ = s.Listener.Close()
		s.Listener = ln
		return ln.Addr().String()
	}
	target := s.Listener.Addr().String()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var group sync.WaitGroup
	group.Add(1)
	go func() {
		defer group.Done()
		for {
			viewer, err := ln.Accept()
			if err != nil {
				return
			}
			relay, err := net.DialTimeout("tcp4", target, time.Second)
			if err != nil {
				_ = viewer.Close()
				return
			}
			group.Add(2)
			for i := 0; i < 2; i++ {
				go func() {
					defer group.Done()
					src, dst := relay, viewer
					if i == 1 {
						src, dst = viewer, relay
					}
					r.pipe(src, dst, i, done)
					_ = src.Close()
					_ = dst.Close()
				}()
			}
		}
	}()
	t.Cleanup(func() { close(done); _ = ln.Close(); group.Wait() })
	return ln.Addr().String()
}

// Serialization is shared per direction. A missing segment holds back only
// later bytes of its own stream. The FIFO releases the backlog in a burst.
func (r *lineRun) due(now time.Time, size, dir int) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.start.IsZero() || now.Before(r.start) {
		return now
	}
	now = r.reserveLocked(now, size, dir)
	ms := now.Sub(r.start).Milliseconds()
	if ms >= r.Duration {
		return r.free[dir]
	}
	s := r.Slots[sort.Search(len(r.Slots), func(i int) bool { return r.Slots[i].At > ms })-1]
	return r.free[dir].Add(time.Duration(s.Delay[dir]+s.Retry[dir]) * time.Millisecond)
}

// Every stream and datagram uses the same serialization clock for this direction.
// Propagation, TCP retry and UDP loss are applied after reserving wire bytes.
func (r *lineRun) reserveLocked(now time.Time, size, dir int) time.Time {
	if now.Before(r.free[dir]) {
		now = r.free[dir]
	}
	r.free[dir] = now.Add(time.Duration(size) * time.Second / time.Duration(125*r.Kbps[dir]))
	return now
}

func (r *lineRun) pipe(src, dst net.Conn, dir int, done <-chan struct{}) {
	type piece struct {
		data []byte
		at   time.Time
	}
	queue := make(chan piece, 32) // bounded to 512 KiB, as in console_way_test
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		defer close(queue)
		buf := make([]byte, 16<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				p := piece{bytes.Clone(buf[:n]), r.due(time.Now(), n, dir)}
				select {
				case queue <- p:
				case <-stop:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	for {
		select {
		case p, ok := <-queue:
			if !ok {
				return
			}
			if d := time.Until(p.at); d > 0 {
				select {
				case <-time.After(d):
				case <-done:
					return
				}
			}
			if _, err := dst.Write(p.data); err != nil {
				return
			}
		case <-done:
			return
		}
	}
}

func (r *lineRun) measure(t *testing.T, tell func(string), words <-chan string, exited <-chan error, browser <-chan struct{}) {
	var record struct {
		Start  int64
		Host   []string
		Viewer json.RawMessage
		End    string
		UDP    *lineEvidence `json:",omitempty"`
	}
	deadline := time.After(30 * time.Second)
	finished := false
	for !finished || record.Viewer == nil || record.End == "" {
		select {
		case start := <-r.ready:
			record.Start = start
			tell(fmt.Sprintf("line %d %d", start, r.Cycle))
			deadline = time.After(time.Duration(r.Duration)*time.Millisecond + 45*time.Second)
		case <-browser:
			t.Fatalf("headless Chrome exited before the result, started=%v host finished=%v viewer=%v end=%v", record.Start != 0, finished, record.Viewer != nil, record.End)
		case word := <-words:
			if strings.Contains(word, " failed ") {
				t.Fatal("line fixture failed", word)
			}
			if strings.HasPrefix(word, "viewer ended ") {
				record.End = strings.TrimPrefix(word, "viewer ")
			}
			if strings.HasPrefix(word, "host ") {
				record.Host = append(record.Host, strings.TrimPrefix(word, "host "))
				if word == "host finished" {
					finished = true
				}
			}
		case data := <-r.result:
			record.Viewer = data
		case <-deadline:
			t.Fatalf("line timed out, started=%v, host finished=%v, viewer finished=%v, host events=%d", record.Start != 0, finished, record.Viewer != nil, len(record.Host))
		}
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("host did not exit")
	}
	if r.udp != nil {
		r.udp.close()
		record.UDP = &r.udp.report
	}
	b, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("FRONTERA_LINE_RECORD"), b, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestConsoleLineFIFO(t *testing.T) {
	r := &lineRun{start: time.Now(), Duration: 1000, Kbps: [2]int64{4000, 1000},
		Slots: []lineSlot{{At: 0, Delay: [2]int64{10, 20}, Retry: [2]int64{200, 0}}, {At: 30, Delay: [2]int64{5, 6}}}}
	if got := r.due(r.start, 1250, 1).Sub(r.start); got != 30*time.Millisecond {
		t.Fatal(got)
	}
	a, b := net.Pipe()
	c, d := net.Pipe()
	defer a.Close()
	defer b.Close()
	defer c.Close()
	defer d.Close()
	go r.pipe(b, c, 0, nil)
	_ = d.SetReadDeadline(time.Now().Add(3 * time.Second))
	sample := bytes.Repeat([]byte("0123456789ABCDEF"), 32768)
	go func() {
		_, _ = a.Write(sample[:1000])
		time.Sleep(40 * time.Millisecond)
		_, _ = a.Write(sample[1000:])
	}()
	actual := make([]byte, len(sample))
	if _, err := io.ReadFull(d, actual[:1]); err != nil || time.Since(r.start) < 210*time.Millisecond {
		t.Fatal("first byte crossed the retransmission wait", err)
	}
	if _, err := io.ReadFull(d, actual[1:]); err != nil || !bytes.Equal(sample, actual) {
		t.Fatal("out of order, missing or early data", err)
	}
}
