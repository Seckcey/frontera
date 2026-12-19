package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// Two encrypted lanes on loopback for the Windows host's socket tests. They keep the relay's own handshake rules and do what
// the client asks in plain words. There is no session, ticket or key here.
func TestPeerSocketFixture(t *testing.T) {
	if os.Getenv("FRONTERA_PEER_SOCKETS") != "1" {
		t.Skip("skipping socket fixture; set FRONTERA_PEER_SOCKETS=1")
	}
	srv := newLoopbackTLSServer(t)
	host := srv.Listener.Addr().String()
	var mu sync.Mutex
	last := ""
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if _, code := validateUpgradeRequest(r, host, "https://frontera-host.invalid"); code != 0 {
			w.WriteHeader(code)
			return
		}
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true, CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			return
		}
		defer conn.CloseNow()
		conn.SetReadLimit(1 << 20)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		for {
			typ, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			word, rest, _ := strings.Cut(string(data), " ")
			number, _ := strconv.Atoi(rest)
			switch {
			case typ == websocket.MessageBinary:
				_ = conn.Write(ctx, typ, data)
			case word == "goodbye":
				_ = conn.Close(websocket.StatusNormalClosure, "")
				return
			case word == "vanish":
				return
			case word == "pause":
				time.Sleep(time.Duration(number) * time.Millisecond)
			case word == "pieces": // One message in many fragments.
				out, err := conn.Writer(ctx, websocket.MessageBinary)
				if err != nil {
					return
				}
				for left := number; left > 0; left -= 1000 {
					_, _ = out.Write(bytes.Repeat([]byte{7}, min(left, 1000)))
				}
				_ = out.Close()
			case word == "last":
				mu.Lock()
				answer := "last was " + last
				mu.Unlock()
				_ = conn.Write(ctx, websocket.MessageText, []byte(answer))
			default:
				mu.Lock()
				last = string(data)
				mu.Unlock()
				_ = conn.Write(ctx, typ, data)
			}
		}
	})
	srv.StartTLS()
	defer srv.Close()
	digest := sha256.Sum256(srv.Certificate().Raw)
	fmt.Printf("PEER_SOCKETS=%s %s\n", host[strings.LastIndex(host, ":")+1:], hex.EncodeToString(digest[:]))

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Minute):
		t.Fatal("socket fixture reached its time limit")
	}
	srv.CloseClientConnections()
}
