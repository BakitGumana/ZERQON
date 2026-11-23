package agent

// C2 frontier tests: the pure data structure (dedupe, depth, branch
// budget, pin, checkpoint) and the frontier-driven loop (follow-ups feed
// the frontier; Resume restores the tried set).

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/llm"
)

// pathRecorder is a plain target server recording every request path.
type pathRecorder struct {
	mu   sync.Mutex
	hits int
	seen map[string]bool
}

func newPathRecorder(t *testing.T) (*pathRecorder, *httptest.Server) {
	t.Helper()
	p := &pathRecorder{seen: map[string]bool{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.hits++
		p.seen[r.URL.Path] = true
		p.mu.Unlock()
		_, _ = w.Write([]byte("<html>page " + r.URL.Path + "</html>"))
	}))
	t.Cleanup(srv.Close)
	return p, srv
}

func (p *pathRecorder) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hits
}

func (p *pathRecorder) visited(path string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seen[path]
}

func TestFrontierDedupesAcrossSources(t *testing.T) {
	fr := NewFrontier(0, 0)
	if st := fr.Push(Candidate{URL: "https://x.test/admin/?a=1"}); st != Queued {
		t.Fatalf("first push: %s", st)
	}
	// same request, different source/shape (trailing slash, query order)
	for _, c := range []Candidate{
		{URL: "https://x.test/admin?a=1", Source: "model"},
		{URL: "https://X.test/admin/?a=1", Source: "crawl"},
	} {
		if st := fr.Push(c); st != SkipTried {
			t.Errorf("duplicate %q pushed as %q, want %q", c.URL, st, SkipTried)
		}
	}
	if fr.Len() != 1 {
		t.Fatalf("queue length %d, want 1", fr.Len())
	}
}

func TestFrontierDepthCapAndBranchBudget(t *testing.T) {
	fr := NewFrontier(2, 2)
	if st := fr.Push(Candidate{URL: "https://x.test/d3", Depth: 3}); st != SkipTooDeep {
		t.Fatalf("depth cap: %s, want %s", st, SkipTooDeep)
	}
	if st := fr.Push(Candidate{URL: "https://x.test/d2", Depth: 2, Parent: "https://x.test/root"}); st != Queued {
		t.Fatalf("within caps: %s", st)
	}
	// parent branch budget = 2: third follow-up of the same parent is capped
	fr.Push(Candidate{URL: "https://x.test/b2", Depth: 1, Parent: "https://x.test/root"})
	if st := fr.Push(Candidate{URL: "https://x.test/b3", Depth: 1, Parent: "https://x.test/root"}); st != SkipCapped {
		t.Fatalf("branch budget: %s, want %s", st, SkipCapped)
	}
	if st := fr.Push(Candidate{URL: "https://x.test/other", Depth: 1, Parent: "https://x.test/elsewhere"}); st != Queued {
		t.Fatalf("other parent unaffected: %s", st)
	}
	// malformed candidates never queue
	if st := fr.Push(Candidate{URL: "", Source: "model"}); st != SkipFrontier {
		t.Fatalf("empty url: %s", st)
	}
}

func TestFrontierPinReorders(t *testing.T) {
	fr := NewFrontier(0, 0)
	for _, u := range []string{"https://x.test/a", "https://x.test/b", "https://x.test/c", "https://x.test/d"} {
		fr.Push(Candidate{URL: u})
	}
	if n := fr.Pin([]string{"/d", "/b"}); n != 2 {
		t.Fatalf("pinned %d, want 2", n)
	}
	var order []string
	for {
		c, ok := fr.Pop()
		if !ok {
			break
		}
		order = append(order, c.URL)
	}
	// pinned first, FIFO within the pinned set, then the rest in order
	want := "https://x.test/b https://x.test/d https://x.test/a https://x.test/c"
	if strings.Join(order, " ") != want {
		t.Fatalf("pop order %q, want %q", strings.Join(order, " "), want)
	}
}

func TestFrontierSnapshotRoundTrip(t *testing.T) {
	fr := NewFrontier(5, 20)
	fr.Push(Candidate{URL: "https://x.test/q1", Depth: 1, Source: "finding", Reason: "r1"})
	fr.Push(Candidate{URL: "https://x.test/q2", Depth: 0, Source: "model"})
	fr.Push(Candidate{URL: "https://x.test/sent", Source: "model"})
	fr.Pop() // sent → tried

	b, err := fr.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	fr2 := NewFrontier(5, 20)
	if err := fr2.Restore(b); err != nil {
		t.Fatal(err)
	}
	if fr2.Len() != 2 {
		t.Fatalf("restored queue %d, want 2", fr2.Len())
	}
	if !fr2.Tried("GET", "https://x.test/sent") {
		t.Error("tried set lost in round-trip")
	}
	// queued candidates are marked tried at enqueue time by design: the
	// whole-run tried set means queued items can never be re-proposed
	if !fr2.Tried("GET", "https://x.test/q1") {
		t.Error("queued candidate lost from the tried set")
	}
	// a restored frontier still dedupes
	if st := fr2.Push(Candidate{URL: "https://x.test/sent"}); st != SkipTried {
		t.Fatalf("restored tried set not enforced: %s", st)
	}
}

// the loop: follow-ups proposed with a probe queue into the frontier and
// dispatch on later steps WITHOUT another model call.
func TestAgentRunFrontierFeedsFollowUps(t *testing.T) {
	rec, target := newPathRecorder(t)

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	fm := &fakeModel{
		model: "m",
		probes: []string{
			`{"url":"` + target.URL + `/one","why":"start","follow_ups":[{"url":"` + target.URL + `/two","why":"revealed by /one"}]}`,
		},
		summary: `{"summary":"done"}`,
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	res, err := a.Run(context.Background(), Options{ScanID: scanID, MaxSteps: 5})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Steps != 2 {
		t.Fatalf("steps %d, want 2 (probe + frontier follow-up)", res.Steps)
	}
	if !rec.visited("/one") || !rec.visited("/two") {
		t.Fatalf("target missed a request — the follow-up never dispatched (%v)", rec.seen)
	}
	// after the frontier drains, the model free-proposes until the script
	// runs out (strike-out) — only the first two sends matter here
}

// Resume: a checkpointed tried set makes repeat proposals skip instead of
// re-probing, even before the model says anything new.
func TestAgentRunResumeHonorsTriedSet(t *testing.T) {
	rec, target := newPathRecorder(t)

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	// checkpoint: /one was already dispatched in a previous run
	fr := NewFrontier(0, 0)
	if st := fr.Push(Candidate{URL: target.URL + "/one"}); st != Queued {
		t.Fatal(st)
	}
	fr.Pop() // dispatched
	cp, err := fr.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateScanMetadata(scanID, map[string]string{"ai_agent_frontier": string(cp)}); err != nil {
		t.Fatal(err)
	}

	// the model proposes the SAME URL: skipped, never re-sent
	fm := &fakeModel{
		model:   "m",
		probes:  []string{`{"url":"` + target.URL + `/one","why":"again"}`},
		summary: `{"summary":"resumed"}`,
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}
	res, err := a.Run(context.Background(), Options{ScanID: scanID, MaxSteps: 5, Resume: true})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if rec.count() != 0 {
		t.Fatalf("target hit %d times — the resume tried-set was not honored", rec.count())
	}
	if res.Stopped != "refused" {
		t.Fatalf("repeat proposals should strike out, stopped=%q", res.Stopped)
	}
}
