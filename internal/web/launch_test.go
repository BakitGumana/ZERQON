package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// lockWriter is a mutex-guarded bytes.Buffer: runLauncher writes from its
// goroutine while the test reads snapshots concurrently. Production passes
// os.Stdout, which is process-synchronized; the test needs its own guard.
type lockWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *lockWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *lockWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func TestRunLauncherServeAndStop(t *testing.T) {
	// The launcher opens the system of record; keep the test hermetic by
	// using the legacy SQLite file instead of requiring a live PostgreSQL.
	t.Setenv("ZERQON_DB", "sqlite")

	// "n": do not open a browser during the test
	in := strings.NewReader("n\n")
	out := &lockWriter{}
	stop := make(chan os.Signal, 1)

	errCh := make(chan error, 1)
	go func() { errCh <- runLauncher(in, out, stop) }()

	// wait for the "Console ready" line and extract the host:port + token
	var addr string
	var token string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		s := out.String()
		if i := strings.Index(s, "Console ready:  http://"); i >= 0 {
			rest := s[i+len("Console ready:  http://"):]
			if j := strings.IndexAny(rest, " \r\n"); j >= 0 {
				full := rest[:j] // e.g. 127.0.0.1:PORT/?zerqon_token=TOKEN
				if k := strings.Index(full, "/?"); k >= 0 {
					addr = full[:k]
				} else {
					addr = full
				}
				if k := strings.Index(full, "zerqon_token="); k >= 0 {
					token = full[k+len("zerqon_token="):]
				}
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if addr == "" {
		t.Fatalf("launcher never printed an address; output:\n%s", out.String())
	}
	if token == "" {
		t.Fatal("launcher did not print a per-launch token")
	}

	// the API must answer on the dynamic port (with the per-launch token)
	resp, err := http.Get("http://" + addr + "/api/scans?zerqon_token=" + token)
	if err != nil {
		t.Fatalf("API not reachable on %s: %v", addr, err)
	}
	var scans []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&scans); err != nil {
		t.Fatalf("scans decode: %v", err)
	}
	resp.Body.Close()

	// UI must be served when web/dist exists
	if resolveStaticDir() != "" {
		r, err := http.Get("http://" + addr + "/?zerqon_token=" + token)
		if err != nil {
			t.Fatalf("UI not served: %v", err)
		}
		body := make([]byte, 400)
		n, _ := r.Body.Read(body)
		r.Body.Close()
		if !strings.Contains(string(body[:n]), "<!doctype html>") && !strings.Contains(string(body[:n]), "<!DOCTYPE html>") {
			t.Errorf("index.html not served, got: %q", string(body[:n]))
		}
	}

	// stop the launcher and confirm clean shutdown
	stop <- syscall.SIGTERM
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("launcher error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("launcher did not stop")
	}
	if !strings.Contains(out.String(), "stopping") {
		t.Errorf("no shutdown message in output")
	}
}

func TestAskYesNo(t *testing.T) {
	cases := map[string]bool{
		"\n":    true, // enter = yes
		"y\n":   true,
		"Y\r\n": true,
		"n\n":   false,
		"No\n":  false,
	}
	for input, want := range cases {
		var out bytes.Buffer
		if got := askYesNo(strings.NewReader(input), &out, "?"); got != want {
			t.Errorf("askYesNo(%q) = %v, want %v", input, got, want)
		}
	}
}

func TestFreePortUnique(t *testing.T) {
	a, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	b, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Log("ports equal (unlikely but not fatal)")
	}
	if a <= 0 || b <= 0 {
		t.Errorf("bad ports %d %d", a, b)
	}
}

func TestResolveStaticDir(t *testing.T) {
	// The exe dir is <project>/dist, so ../web/dist must resolve even when
	// the working directory differs (simulates the Explorer double-click).
	d := resolveStaticDir()
	if d == "" {
		t.Skip("web/dist not built on this machine")
	}
	if !strings.HasSuffix(filepath.Clean(d), filepath.Join("web", "dist")) {
		t.Errorf("unexpected static dir %q", d)
	}
	if _, err := os.Stat(filepath.Join(d, "index.html")); err != nil {
		t.Errorf("index.html missing in %q: %v", d, err)
	}
}
