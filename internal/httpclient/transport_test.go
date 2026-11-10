package httpclient

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func TestChunkedTransferEncoding(t *testing.T) {
	var chunked bool
	var mu sync.Mutex
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		chunked = len(r.TransferEncoding) == 1 && r.TransferEncoding[0] == "chunked" && len(b) > 0
		mu.Unlock()
	}))
	defer ts.Close()

	c, err := New(fastSettings(func(s *core.ScanSettings) { s.Chunked = true }))
	if err != nil {
		t.Fatal(err)
	}
	hdr := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	if _, err := c.Do(context.Background(), "POST", ts.URL, []byte("a=1&b=2"), hdr); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !chunked {
		t.Error("chunked mode should send Transfer-Encoding: chunked")
	}
}

func TestPadRequests(t *testing.T) {
	var parsed map[string][]string
	var mu sync.Mutex
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		parsed = r.PostForm
		mu.Unlock()
	}))
	defer ts.Close()

	c, err := New(fastSettings(func(s *core.ScanSettings) { s.PadRequests = true }))
	if err != nil {
		t.Fatal(err)
	}
	hdr := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	if _, err := c.Do(context.Background(), "POST", ts.URL, []byte("id=1"), hdr); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(parsed["rmwpad"]) == 0 {
		t.Errorf("pad-requests should append an rmwpad field, got %v", parsed)
	}
	if len(parsed["id"]) == 0 || parsed["id"][0] != "1" {
		t.Errorf("original fields must survive padding: %v", parsed)
	}
}

func TestRotateProtocolAlternates(t *testing.T) {
	c, err := New(fastSettings(func(s *core.ScanSettings) { s.RotateProtocol = true }))
	if err != nil {
		t.Fatal(err)
	}
	e := c.pick()
	seen := map[*http.Client]bool{}
	for i := 0; i < 20; i++ {
		seen[c.chooseClient(e, false)] = true
	}
	if len(seen) < 2 {
		t.Errorf("rotate-protocol should alternate between the two clients, saw %d", len(seen))
	}
}
