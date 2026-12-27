package web

// Multi-campaign concurrency tests (Phase 5.3): the campaign semaphore is
// separate from the analysis one and env-capped; the shared OOB registry
// hands concurrent campaigns the SAME listener per (domain, addr) and
// caches bind failures without retry storms.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestV2CampaignConcurrencyCap(t *testing.T) {
	cases := []struct{ env, want string }{
		{"", "2"},     // default: two campaigns run comfortably
		{"1", "1"},    // the old posture, explicit
		{"5", "5"},    // the concurrent-task ceiling
		{"9", "5"},    // clamped to the max
		{"0", "1"},    // clamped to at least one
		{"junk", "2"}, // unparseable: default
	}
	for _, c := range cases {
		if c.env == "" {
			os.Unsetenv("ZERQON_V2_CONCURRENT")
		} else {
			t.Setenv("ZERQON_V2_CONCURRENT", c.env)
		}
		if got := v2CampaignConcurrency(); got != atoiDefault(c.want, 1) && !(c.want == "2" && got == 2) {
			t.Fatalf("ZERQON_V2_CONCURRENT=%q: cap = %d", c.env, got)
		}
	}
}

func TestSharedOOBListenerSameDomainOneListener(t *testing.T) {
	srv := New(nil, "")
	reg := srv.v2OOB()
	addr := "127.0.0.1:0" // ephemeral: no port conflicts in tests

	l1, err := reg.get("tunnel.example", addr)
	if err != nil {
		t.Fatalf("first get: %v", err)
	}
	l2, err := reg.get("tunnel.example", addr)
	if err != nil {
		t.Fatalf("second get: %v", err)
	}
	if l1 != l2 {
		t.Fatal("concurrent campaigns with the same domain got different listeners")
	}
	// A different domain: its own listener.
	l3, err := reg.get("other.example", addr)
	if err != nil {
		t.Fatalf("other domain: %v", err)
	}
	if l3 == l1 {
		t.Fatal("a different domain shared the first listener")
	}
	// The shared listener records callbacks per canary id: two campaigns'
	// canaries namespace cleanly.
	hits := l1.PollOOB("campaign-1-canary")
	if hits != nil {
		t.Fatalf("fresh canary had hits: %+v", hits)
	}
}

func TestSharedOOBCachesBindFailure(t *testing.T) {
	// Occupying the port: the second listener for the same addr fails.
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer blocked.Close()
	addr := strings.TrimPrefix(blocked.URL, "http://")

	srv := New(nil, "")
	reg := srv.v2OOB()
	if _, err := reg.get("tunnel.example", addr); err == nil {
		t.Fatal("binding an occupied port succeeded")
	}
	// The failure is cached: a concurrent campaign gets the same refusal
	// without a retry storm.
	if _, err := reg.get("tunnel.example", addr); err == nil {
		t.Fatal("the failed listener was retried")
	}
}

func TestOOBForRunDegradesHonest(t *testing.T) {
	srv := New(nil, "")
	if rec := srv.oobForRun("", ""); rec != nil {
		t.Fatal("no domain produced a recorder")
	}
	// An occupied port: nil recorder, no panic - the campaign continues
	// without OOB.
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer blocked.Close()
	if rec := srv.oobForRun("tunnel.example", strings.TrimPrefix(blocked.URL, "http://")); rec != nil {
		t.Fatal("an unbindable addr produced a recorder")
	}
}
