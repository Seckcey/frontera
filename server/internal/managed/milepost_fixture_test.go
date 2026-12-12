package managed

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMilepostLoopbackFixture(t *testing.T) {
	dir := os.Getenv("FRONTERA_MILEPOST_FIXTURE_DIR")
	if dir == "" {
		t.Skip("local Milepost fixture is opt-in")
	}
	handler, err := NewMilepostHandler(os.Getenv("FRONTERA_MILEPOST_FIXTURE_SECRET"))
	if err != nil {
		t.Fatal(err)
	}
	stopPath := filepath.Join(dir, "stop")
	if _, err := os.Stat(stopPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Milepost fixture needs a fresh temporary directory")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       5 * time.Second,
		MaxHeaderBytes:    4096,
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	defer func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	}()

	readyPath := filepath.Join(dir, "ready")
	ready, err := os.OpenFile(readyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(readyPath)
	_, writeErr := io.WriteString(ready, "http://"+listener.Addr().String()+"\n")
	closeErr := ready.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		t.Fatal(err)
	}

	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-served:
			t.Fatalf("Milepost fixture stopped early: %v", err)
		case <-deadline.C:
			t.Fatal("Milepost fixture timed out")
		case <-ticker.C:
			if _, err := os.Stat(stopPath); err == nil {
				return
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
	}
}
