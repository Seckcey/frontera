package managed

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// way is the line between one end of a session and this relay. It can be slow, and it can go silent for a while, as a bad wireless
// connection does. Nothing that was sent is lost or changes its order. It arrives when the line is back. So this is harder than lost
// packets in one respect, because nothing at all arrives meanwhile, and easier in another: nobody has to send anything again.
type way struct {
	mu        sync.Mutex
	silent    map[string]time.Time // Until when nothing passes, for each lane and in both directions.
	delay     time.Duration        // For each direction.
	extra     time.Duration        // On top of that, until lateUntil.
	lateUntil time.Time
	rate      int // Bytes per second for each lane and direction. Zero for no limit.
}

const wayRoom = 512 << 10 // What a line takes before whoever sends has to wait.

var wayLanes = []string{"control", "media", "calls"}

func (w *way) command(word, rest string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var lane string
	var first, second int
	switch word {
	case "freeze":
		if n, _ := fmt.Sscan(rest, &lane, &first); n != 2 || first < 0 {
			return errors.New("freeze needs a lane and a time")
		}
		known := false
		for _, one := range wayLanes {
			if lane == one || lane == "all" {
				w.silent[one], known = time.Now().Add(time.Duration(first)*time.Millisecond), true
			}
		}
		if !known {
			return errors.New("there is no such lane")
		}
	case "delay":
		if n, _ := fmt.Sscan(rest, &first); n != 1 || first < 0 {
			return errors.New("delay needs a time")
		}
		w.delay = time.Duration(first) * time.Millisecond
	case "late":
		if n, _ := fmt.Sscan(rest, &first, &second); n != 2 || first < 0 || second < 0 {
			return errors.New("late needs two times")
		}
		w.extra, w.lateUntil = time.Duration(first)*time.Millisecond, time.Now().Add(time.Duration(second)*time.Millisecond)
	case "limit":
		if n, _ := fmt.Sscan(rest, &first); n != 1 || first < 0 {
			return errors.New("limit needs kbit/s")
		}
		w.rate = first * 125
	}
	return nil
}

// due is when something that is sent now arrives, if the line does not go silent again before. What is sent into a silence begins its
// way at the end of it.
func (w *way) due(lane string, now time.Time) time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	if end := w.silent[lane]; end.After(now) {
		now = end
	}
	if now.Before(w.lateUntil) {
		now = now.Add(w.extra)
	}
	return now.Add(w.delay)
}

// held is how long the lane is still silent, and how much later than that everything arrives which it has held back.
func (w *way) held(lane string) (left, after time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	end := w.silent[lane]
	if end.Before(w.lateUntil) {
		after = w.extra
	}
	return time.Until(end), after
}

// wait lets a call to Milepost wait for the line, there and back.
func (w *way) wait(lane string) {
	time.Sleep(time.Until(w.due(lane, time.Now())))
	for left, after := w.held(lane); left > 0; left, after = w.held(lane) {
		time.Sleep(left + after)
	}
}

func (w *way) calls(next http.HandlerFunc) http.HandlerFunc {
	return func(out http.ResponseWriter, r *http.Request) {
		w.wait("calls")
		next(&wayAnswer{ResponseWriter: out, way: w}, r)
	}
}

// wayAnswer keeps an answer back until the line takes it.
type wayAnswer struct {
	http.ResponseWriter
	way  *way
	once sync.Once
}

func (a *wayAnswer) WriteHeader(code int) {
	a.once.Do(func() { a.way.wait("calls") })
	a.ResponseWriter.WriteHeader(code)
}

func (a *wayAnswer) Write(b []byte) (int, error) {
	a.once.Do(func() { a.way.wait("calls") })
	return a.ResponseWriter.Write(b)
}

// socket lets one of the four long connections go over this line.
func (w *way) socket(lane string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(&waySocket{ResponseWriter: out, way: w, lane: lane}, r)
	})
}

type waySocket struct {
	http.ResponseWriter
	way  *way
	lane string
}

func (s *waySocket) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, both, err := http.NewResponseController(s.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	made := &wayConn{Conn: conn, way: s.way, lane: s.lane, gone: make(chan struct{}), in: newWayQueue(), out: newWayQueue()}
	go made.pass(s.way, s.lane, made.out, func(b []byte) error { _, err := conn.Write(b); return err })
	go made.pass(s.way, s.lane, made.in, nil)
	go func() { // Everything that arrives goes into the queue first.
		for {
			b := make([]byte, 16<<10)
			n, err := conn.Read(b)
			if !made.in.put(wayPiece{data: b[:n], due: s.way.due(s.lane, time.Now()), err: err}, made.gone) || err != nil {
				return
			}
		}
	}()
	return made, bufio.NewReadWriter(both.Reader, bufio.NewWriter(made)), nil
}

type wayPiece struct {
	data []byte
	due  time.Time
	err  error
}

// A queue with room for so many bytes.
type wayQueue struct {
	mu    sync.Mutex
	list  []wayPiece
	bytes int
	more  chan struct{}
	less  chan struct{}
	ready chan wayPiece // What has crossed the line, for reading.
}

func newWayQueue() *wayQueue {
	return &wayQueue{more: make(chan struct{}, 1), less: make(chan struct{}, 1), ready: make(chan wayPiece)}
}

func tell(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

func (q *wayQueue) put(p wayPiece, gone chan struct{}) bool {
	for {
		q.mu.Lock()
		if q.bytes == 0 || q.bytes+len(p.data) <= wayRoom {
			q.list, q.bytes = append(q.list, p), q.bytes+len(p.data)
			q.mu.Unlock()
			tell(q.more)
			return true
		}
		q.mu.Unlock()
		select {
		case <-q.less:
		case <-gone:
			return false
		}
	}
}

func (q *wayQueue) take(gone chan struct{}) (wayPiece, bool) {
	for {
		q.mu.Lock()
		if len(q.list) > 0 {
			p := q.list[0]
			q.list, q.bytes = q.list[1:], q.bytes-len(p.data)
			q.mu.Unlock()
			tell(q.less)
			return p, true
		}
		q.mu.Unlock()
		select {
		case <-q.more:
		case <-gone:
			return wayPiece{}, false
		}
	}
}

type wayConn struct {
	net.Conn
	way     *way
	lane    string
	gone    chan struct{}
	once    sync.Once
	in, out *wayQueue
	rest    []byte
}

// until waits for that moment. False once the connection is closed.
func (c *wayConn) until(when time.Time) bool {
	if left := time.Until(when); left > 0 {
		select {
		case <-time.After(left):
		case <-c.gone:
			return false
		}
	}
	return true
}

// heard waits while the lane is silent, and after that for what "late" has added, because what was held back arrives late as well.
// It has to be asked right before anything arrives: a silence can begin while a piece still waits for something else.
func (c *wayConn) heard(w *way, lane string) bool {
	for {
		left, after := w.held(lane)
		if left <= 0 {
			return true
		}
		if !c.until(time.Now().Add(left + after)) {
			return false
		}
	}
}

// pass brings one piece after another to the other end of the line.
func (c *wayConn) pass(w *way, lane string, q *wayQueue, write func([]byte) error) {
	var free time.Time // When the line has carried everything before.
	for {
		p, ok := q.take(c.gone)
		if !ok {
			return
		}
		if !c.until(p.due) || !c.heard(w, lane) {
			return
		}
		w.mu.Lock()
		rate := w.rate
		w.mu.Unlock()
		if now := time.Now(); free.Before(now) {
			free = now
		}
		if rate > 0 {
			free = free.Add(time.Duration(len(p.data)) * time.Second / time.Duration(rate))
			if !c.until(free) {
				return
			}
		}
		if write == nil {
			for handed := false; !handed; {
				if !c.heard(w, lane) { // Whoever reads can come much later than the piece, and the line can have gone silent since.
					return
				}
				select {
				case q.ready <- p:
					handed = true
				case <-time.After(time.Millisecond):
				case <-c.gone:
					return
				}
			}
			if p.err != nil {
				return
			}
			continue
		}
		if !c.heard(w, lane) {
			return
		}
		if write(p.data) != nil {
			_ = c.Close()
			return
		}
	}
}

func (c *wayConn) Read(b []byte) (int, error) {
	if len(c.rest) == 0 {
		select {
		case p := <-c.in.ready:
			if len(p.data) == 0 {
				if p.err == nil {
					p.err = io.ErrNoProgress
				}
				return 0, p.err
			}
			c.rest = p.data
		case <-c.gone:
			return 0, net.ErrClosed
		}
	}
	n := copy(b, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

func (c *wayConn) Write(b []byte) (int, error) {
	select {
	case <-c.gone:
		return 0, net.ErrClosed
	default:
	}
	for done := 0; done < len(b); { // In pieces as they go over a line, so that a limit is felt inside a picture as well.
		n := min(len(b)-done, 16<<10)
		if !c.out.put(wayPiece{data: append([]byte(nil), b[done:done+n]...), due: c.way.due(c.lane, time.Now())}, c.gone) {
			return done, net.ErrClosed
		}
		done += n
	}
	return len(b), nil
}

// Close lets what was already said still go out, as a real line does, but not for long.
func (c *wayConn) Close() error {
	c.once.Do(func() {
		go func() {
			for end := time.Now().Add(400 * time.Millisecond); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
				c.out.mu.Lock()
				left := len(c.out.list)
				c.out.mu.Unlock()
				if left == 0 {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			close(c.gone)
			_ = c.Conn.Close()
		}()
	})
	return nil
}

// The relay sets its own limits for every read and write, and ends a connection by closing it.
func (c *wayConn) SetDeadline(time.Time) error      { return nil }
func (c *wayConn) SetReadDeadline(time.Time) error  { return nil }
func (c *wayConn) SetWriteDeadline(time.Time) error { return nil }

// The line itself has to be right before it can say anything about the product.
func TestWayLosesNothingAndGoesSilent(t *testing.T) {
	w := &way{silent: map[string]time.Time{}}
	echo := http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(out, r, nil)
		if err != nil {
			return
		}
		conn.SetReadLimit(1 << 20)
		for {
			kind, message, err := conn.Read(r.Context())
			if err != nil || conn.Write(r.Context(), kind, message) != nil {
				return
			}
		}
	})
	mux := http.NewServeMux()
	mux.Handle("/control", w.socket("control", echo))
	mux.Handle("/media", w.socket("media", echo))
	mux.HandleFunc("/call", w.calls(func(out http.ResponseWriter, _ *http.Request) { _, _ = out.Write([]byte("answer")) }))
	server := httptest.NewServer(mux)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	open := func(lane string) *websocket.Conn {
		conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/"+lane, nil)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetReadLimit(1 << 20)
		return conn
	}
	control, media := open("control"), open("media")
	defer control.CloseNow()
	defer media.CloseNow()
	trip := func(conn *websocket.Conn, size int, mark byte) time.Duration {
		began := time.Now()
		sent := bytes.Repeat([]byte{mark}, size)
		if err := conn.Write(ctx, websocket.MessageBinary, sent); err != nil {
			t.Fatal(err)
		}
		_, back, err := conn.Read(ctx)
		if err != nil || !bytes.Equal(back, sent) {
			t.Fatalf("message %d came back wrong: %v, %d bytes", mark, err, len(back))
		}
		return time.Since(began)
	}
	for mark := byte(1); mark < 20; mark++ {
		trip(media, 245_760, mark)
	}
	if err := w.command("freeze", "media 700"); err != nil {
		t.Fatal(err)
	}
	if took := trip(control, 500, 1); took > 300*time.Millisecond {
		t.Errorf("the other lane took %v", took)
	}
	if took := trip(media, 245_760, 20); took < 600*time.Millisecond || took > 1500*time.Millisecond {
		t.Errorf("the silent lane took %v", took)
	}
	if err := w.command("freeze", "all 500"); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	answer, err := http.Get(server.URL + "/call")
	if err != nil {
		t.Fatal(err)
	}
	_ = answer.Body.Close()
	if took := time.Since(began); took < 400*time.Millisecond {
		t.Errorf("a call took only %v", took)
	}
	if err := w.command("delay", "50"); err != nil {
		t.Fatal(err)
	}
	if took := trip(control, 100, 2); took < 100*time.Millisecond {
		t.Errorf("there and back took only %v", took)
	}
	if err := errors.Join(w.command("delay", "0"), w.command("limit", "8000")); err != nil {
		t.Fatal(err)
	}
	if took := trip(media, 200_000, 21); took < 380*time.Millisecond { // 200 ms each way at 1 MB/s.
		t.Errorf("a limited lane took only %v", took)
	}
	// A silence that begins in the middle of a slow transfer holds back what has not arrived yet, in both directions.
	if err := w.command("limit", "4000"); err != nil { // 250 ms for 125,000 bytes, one way.
		t.Fatal(err)
	}
	for mark, delay := range []time.Duration{100 * time.Millisecond, 350 * time.Millisecond} { // On the way there, and on the way back.
		done := make(chan time.Duration, 1)
		began := time.Now()
		go func() { done <- trip(media, 125_000, byte(30+mark)) }()
		time.Sleep(delay)
		if err := w.command("freeze", "media 800"); err != nil {
			t.Fatal(err)
		}
		if took := <-done; took < delay+800*time.Millisecond {
			t.Errorf("a message crossed a silence that began after %v: %v", delay, time.Since(began))
		}
	}
	// What a silence has held back arrives later than its end, if the line is said to be late then.
	if err := errors.Join(w.command("limit", "0"), w.command("freeze", "all 300"), w.command("late", "400 900")); err != nil {
		t.Fatal(err)
	}
	if took := trip(control, 100, 40); took < 1000*time.Millisecond {
		t.Errorf("a late line took only %v", took)
	}
	for _, wrong := range []string{"freeze nothing 100", "freeze media", "freeze media -1", "late 5", "limit fast"} {
		word, rest, _ := strings.Cut(wrong, " ")
		if w.command(word, rest) == nil {
			t.Errorf("%q was accepted", wrong)
		}
	}
}
