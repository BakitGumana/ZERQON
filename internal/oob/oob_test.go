package oob

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestListenerRecordsCallbacks starts the listener on an ephemeral port,
// fires a callback, and asserts Poll returns it.
func TestListenerRecordsCallbacks(t *testing.T) {
	l := New("127.0.0.1:0")
	l.Domain = "canary.example"
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	base := "http://" + l.Addr()

	id, err := NewCanary()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(base + "/" + id + "?probe=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	hits := l.Poll(id)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit for %s, got %d", id, len(hits))
	}
	if !strings.Contains(hits[0].Path, id) {
		t.Errorf("hit path=%q", hits[0].Path)
	}

	// subdomain form: Host header carries the id
	req, _ := http.NewRequest("GET", base+"/x", nil)
	req.Host = id + ".canary.example"
	if _, err := http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	}
	hits = l.Poll(id)
	if len(hits) != 2 {
		t.Fatalf("expected 2 hits (path + subdomain), got %d", len(hits))
	}

	// unknown ids stay empty
	if len(l.Poll("nobody")) != 0 {
		t.Error("unknown id should have no hits")
	}
}

// TestWaitReturnsOnHit verifies the helper stops waiting at the first hit.
func TestWaitReturnsOnHit(t *testing.T) {
	l := New("127.0.0.1:0")
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	base := "http://" + l.Addr()

	id, _ := NewCanary()
	go func() {
		time.Sleep(150 * time.Millisecond)
		http.Get(base + "/" + id)
	}()
	got := l.Wait(context.Background(), []string{id}, 3*time.Second)
	if len(got) == 0 {
		t.Fatal("Wait should return the hitting id")
	}
}
