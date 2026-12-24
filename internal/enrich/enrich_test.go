package enrich

// The enrichment contract: one host per campaign, DNS + probe facts on the
// graph, private answers NAMED and not probed, failures recorded as facts
// rather than swallowed, and Submit that never blocks the worker.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
)

type fakeResolver struct {
	ips    []net.IPAddr
	cname  string
	txts   []string
	err    error
	calls  int
	cnameE error
}

func (f *fakeResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.ips, nil
}
func (f *fakeResolver) LookupCNAME(_ context.Context, _ string) (string, error) {
	return f.cname, f.cnameE
}
func (f *fakeResolver) LookupMX(_ context.Context, _ string) ([]*net.MX, error) {
	return nil, nil
}
func (f *fakeResolver) LookupTXT(_ context.Context, _ string) ([]string, error) {
	return f.txts, nil
}

type fakeProber struct {
	result *ProbeResult
	err    error
	calls  int
	urls   []string
}

func (f *fakeProber) Probe(_ context.Context, url string) (*ProbeResult, error) {
	f.calls++
	f.urls = append(f.urls, url)
	if f.err != nil {
		return nil, f.err
	}
	return f.result, nil
}

// factsFor drains the graph's fact nodes for the task.
func factsFor(t *testing.T, g *graph.Service, taskID string) []string {
	t.Helper()
	nodes, err := g.Nodes(context.Background(), taskID)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, n := range nodes {
		if n.Kind == core.NodeFact {
			out = append(out, n.Title+" | "+n.Body)
		}
	}
	return out
}

func newTestService(t *testing.T, r Resolver, p Prober) (*Service, *graph.Service) {
	t.Helper()
	g := graph.New(graph.NewMemoryStore())
	s := New(g, "task-e")
	s.Resolver = r
	s.Prober = p
	s.Timeout = 2 * time.Second
	return s, g
}

func runOne(t *testing.T, s *Service) {
	t.Helper()
	runOneFor(t, s, "")
}

func runOneFor(t *testing.T, s *Service, intentID string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	if intentID != "" {
		s.SubmitFor(intentID, "host.test")
	} else {
		s.Submit("host.test")
	}
	// Submit twice: the second must be a no-op (one enrichment per campaign).
	s.Submit("host.test")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(factsFor(t, s.Graph, s.TaskID)) >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit on cancel")
	}
}

func TestEnrichRecordsDNSAndHTTPFacts(t *testing.T) {
	r := &fakeResolver{ips: []net.IPAddr{
		{IP: net.ParseIP("93.184.216.34")},
		{IP: net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")},
	}, cname: "origin.host.test.", txts: []string{"v=spf1 -all"}}
	p := &fakeProber{result: &ProbeResult{Status: 200, FinalURL: "https://host.test/",
		Title: "Example", Server: "nginx", Bytes: 1234}}
	s, g := newTestService(t, r, p)
	runOne(t, s)

	facts := factsFor(t, g, s.TaskID)
	if len(facts) < 2 {
		t.Fatalf("facts = %v, want dns + http", facts)
	}
	var dns, httpFact string
	for _, f := range facts {
		if strings.HasPrefix(f, "dns: host.test") {
			dns = f
		}
		if strings.HasPrefix(f, "http: host.test") {
			httpFact = f
		}
	}
	if dns == "" {
		t.Fatalf("dns fact missing: %v", facts)
	}
	for _, want := range []string{"93.184.216.34", "2606:2800", "CNAME=origin.host.test", "TXT=1"} {
		if !strings.Contains(dns, want) {
			t.Errorf("dns fact missing %q: %s", want, dns)
		}
	}
	if httpFact == "" || !strings.Contains(httpFact, "200") || !strings.Contains(httpFact, "Example") || !strings.Contains(httpFact, "nginx") {
		t.Errorf("http fact wrong: %q", httpFact)
	}
	// Dedup: one enrichment per campaign.
	if r.calls != 1 {
		t.Fatalf("resolver called %d times, want 1 (the duplicate Submit is a no-op)", r.calls)
	}
}

func TestEnrichNamesPrivateAndSkipsProbe(t *testing.T) {
	r := &fakeResolver{ips: []net.IPAddr{{IP: net.ParseIP("10.1.2.3")}}}
	p := &fakeProber{}
	s, g := newTestService(t, r, p)
	runOne(t, s)

	facts := factsFor(t, g, s.TaskID)
	var httpFact string
	for _, f := range facts {
		if strings.HasPrefix(f, "http: host.test") {
			httpFact = f
		}
	}
	if p.calls != 0 {
		t.Fatalf("private host must not be probed (probed %d times)", p.calls)
	}
	if httpFact == "" || !strings.Contains(httpFact, "private") {
		t.Fatalf("private answer must be named in the http fact: %q", httpFact)
	}
	var dns string
	for _, f := range facts {
		if strings.HasPrefix(f, "dns:") {
			dns = f
		}
	}
	if !strings.Contains(dns, "(private)") {
		t.Fatalf("dns fact must tag the private answer: %q", dns)
	}
}

func TestEnrichRecordsFailuresHonestly(t *testing.T) {
	r := &fakeResolver{err: &net.DNSError{Err: "no such host", Name: "host.test", IsNotFound: true}}
	p := &fakeProber{err: errors.New("dial: unreachable")}
	s, g := newTestService(t, r, p)
	runOne(t, s)

	facts := factsFor(t, g, s.TaskID)
	var dns, httpFact string
	for _, f := range facts {
		if strings.HasPrefix(f, "dns:") {
			dns = f
		}
		if strings.HasPrefix(f, "http:") {
			httpFact = f
		}
	}
	if dns == "" || !strings.Contains(dns, "nxdomain") {
		t.Fatalf("nxdomain must be recorded, not swallowed: %v", facts)
	}
	if httpFact == "" || !strings.Contains(httpFact, "failed") {
		t.Fatalf("probe failure must be recorded honestly: %q", httpFact)
	}
	if p.calls != 2 {
		t.Fatalf("probe must try https then http once each (calls=%d)", p.calls)
	}
}

func TestEnrichLinksFactsToOriginIntent(t *testing.T) {
	r := &fakeResolver{ips: []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}}
	p := &fakeProber{result: &ProbeResult{Status: 200, FinalURL: "https://host.test/", Bytes: 10}}
	s, g := newTestService(t, r, p)
	ctx := context.Background()
	if err := g.AddNode(ctx, &core.ExplorationNode{
		ID: "intent-1", TaskID: s.TaskID, Kind: core.NodeIntent, Title: "recon", CreatedBy: "planner",
	}); err != nil {
		t.Fatal(err)
	}
	runOneFor(t, s, "intent-1")
	edges, err := g.Edges(ctx, s.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	linked := 0
	for _, e := range edges {
		if e.Src == "intent-1" && e.Edge == core.EdgeYields {
			linked++
		}
	}
	if linked < 2 {
		t.Fatalf("enrichment facts linked to intent = %d, want >= 2 (edges=%v)", linked, edges)
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"https://Host.Example/p?x=1": "host.example",
		"http://user:pw@host2.test/": "host2.test",
		"host3.test:8443":            "host3.test",
		"HOST4.test.":                "host4.test",
		"   ":                        "",
		"":                           "",
	}
	for in, want := range cases {
		if got := normalizeHost(in); got != want {
			t.Errorf("normalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSubmitNilSafeAndBlocking(t *testing.T) {
	var s *Service
	s.Submit("x") // must not panic
	// A service with no Run started must not block Submit: the queue grows,
	// the worker moves on.
	g := graph.New(graph.NewMemoryStore())
	live := New(g, "task-q")
	start := time.Now()
	for i := 0; i < 100; i++ {
		live.Submit(fmt.Sprintf("h%d.test", i))
	}
	if time.Since(start) > time.Second {
		t.Fatal("Submit blocked without a running drain loop")
	}
}
