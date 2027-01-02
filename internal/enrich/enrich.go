// Package enrich is the campaign's async enrichment pass (roadmap v2
// stage: off the critical path): hosts the recon ladder discovered get a
// DNS answer sheet and a light HTTP probe recorded as graph FACTS, so the
// planner and the operator see what a host actually resolves to and serves
// - without any of it blocking an intent.
//
// Submit is cheap and never blocks the worker; Run drains the queue with
// bounded concurrency and a per-host timeout. A host is enriched once per
// campaign: facts are additive, and re-asking DNS for an answer already on
// the graph is noise the operator reads past.
package enrich

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/httpclient"
)

// Resolver is the DNS seam (tests fake it; production wraps
// net.DefaultResolver).
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupMX(ctx context.Context, host string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, host string) ([]string, error)
}

// defaultResolver wraps net.DefaultResolver with the interface above.
type defaultResolver struct{}

func (defaultResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}
func (defaultResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	return net.DefaultResolver.LookupCNAME(ctx, host)
}
func (defaultResolver) LookupMX(ctx context.Context, host string) ([]*net.MX, error) {
	return net.DefaultResolver.LookupMX(ctx, host)
}
func (defaultResolver) LookupTXT(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, host)
}

// ProbeResult is one light HTTP observation.
type ProbeResult struct {
	Status   int
	Title    string
	Server   string
	FinalURL string
	Bytes    int
}

// Prober is the HTTP seam (tests fake it; production caps the body and the
// time - this is a fact harvest, not a crawl).
type Prober interface {
	Probe(ctx context.Context, url string) (*ProbeResult, error)
}

// defaultProber fetches one URL: 10s timeout, 256 KiB read cap (a title
// lives in the first bytes; a hostile body must not pin the campaign).
type defaultProber struct{ client *http.Client }

// newDefaultProber names no host to its dial guard: a recon pass found these
// hosts, the operator did not write them down, so neither they nor anything
// they redirect to may reach private space.
func newDefaultProber() *defaultProber {
	var rt http.RoundTripper = refuseAll{}
	if t, err := httpclient.NewTaskTransport(httpclient.TaskGuard{}); err == nil {
		rt = t
	}
	return &defaultProber{client: &http.Client{
		Transport: rt,
		Timeout:   10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("enrich: too many redirects")
			}
			return nil
		},
	}}
}

// refuseAll stands in when no guarded transport could be built.
type refuseAll struct{}

func (refuseAll) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("enrich: no guarded transport, refusing to probe")
}

func (p *defaultProber) Probe(ctx context.Context, url string) (*ProbeResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	res := &ProbeResult{
		Status:   resp.StatusCode,
		Server:   resp.Header.Get("Server"),
		FinalURL: resp.Request.URL.String(),
		Bytes:    len(body),
		Title:    extractTitle(body),
	}
	return res, nil
}

// extractTitle pulls <title> out of the first chunk of HTML - the cheap
// grep, not a parser: a malformed page yields a truncated title, which is
// still more fact than none.
func extractTitle(body []byte) string {
	s := strings.ToLower(string(body))
	i := strings.Index(s, "<title")
	if i < 0 {
		return ""
	}
	open := strings.Index(s[i:], ">")
	if open < 0 {
		return ""
	}
	start := i + open + 1
	end := strings.Index(s[start:], "</title>")
	if end < 0 {
		end = len(s) - start
		if end > 200 {
			end = 200
		}
	}
	title := strings.TrimSpace(s[start : start+end])
	if len(title) > 200 {
		title = title[:200]
	}
	return title
}

// Service is one campaign's enrichment queue.
type Service struct {
	Graph    *graph.Service
	TaskID   string
	Resolver Resolver
	Prober   Prober
	// Timeout bounds one host's whole enrichment (DNS + probe).
	Timeout time.Duration
	// InFlight bounds concurrent hosts.
	InFlight int

	mu      sync.Mutex
	seen    map[string]bool // enriched or queued - never twice per campaign
	queue   []enrichJob
	wake    chan struct{}
	once    sync.Once
	stopped chan struct{}
}

// enrichJob is one queued host plus the intent that discovered it. The
// intent id threads provenance onto every fact the harvest writes, so the
// exploration graph can wire the fact back to the worker that caused it.
type enrichJob struct {
	host     string
	intentID string
}

// New builds the service with production seams. Run must be called once
// (typically `go svc.Run(ctx)`) for Submit to do anything.
func New(graph *graph.Service, taskID string) *Service {
	return &Service{
		Graph: graph, TaskID: taskID,
		Resolver: defaultResolver{}, Prober: newDefaultProber(),
		Timeout: 20 * time.Second, InFlight: 4,
		seen: map[string]bool{}, wake: make(chan struct{}, 1), stopped: make(chan struct{}),
	}
}

// Submit queues one host without a known originating intent.
func (s *Service) Submit(host string) {
	s.SubmitFor("", host)
}

// SubmitFor queues one host on behalf of the intent that discovered it.
// Cheap, non-blocking, idempotent: the second submit of a host is a no-op,
// because the first answer is already on the graph and a repeated lookup is
// the noise this pass exists to remove.
func (s *Service) SubmitFor(intentID, host string) {
	if s == nil {
		return
	}
	host = normalizeHost(host)
	if host == "" {
		return
	}
	s.mu.Lock()
	if s.seen[host] {
		s.mu.Unlock()
		return
	}
	s.seen[host] = true
	s.queue = append(s.queue, enrichJob{host: host, intentID: intentID})
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run drains the queue until ctx is cancelled (campaign end). In-flight
// enrichments finish bounded; nothing writes after cancel.
func (s *Service) Run(ctx context.Context) {
	s.once.Do(func() { go func() { <-ctx.Done(); close(s.stopped) }() })
	sem := make(chan struct{}, s.InFlight)
	var wg sync.WaitGroup
	for {
		s.mu.Lock()
		if len(s.queue) == 0 {
			s.mu.Unlock()
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			case <-s.wake:
				continue
			}
		}
		job := s.queue[0]
		s.queue = s.queue[1:]
		s.mu.Unlock()

		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(job enrichJob) {
			defer wg.Done()
			defer func() { <-sem }()
			s.enrichOne(ctx, job.host, job.intentID)
		}(job)
	}
}

// enrichOne resolves and probes one host, recording the answers as facts.
// Facts are additive and honest: a failed lookup is recorded as exactly
// that, a host resolving into private space is NAMED as such (valuable
// intel), and the probe skips private answers - the campaign's egress
// policy would refuse them anyway, and pretending to probe would be worse
// than saying why not.
func (s *Service) enrichOne(ctx context.Context, host, intentID string) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	var b strings.Builder
	private := false
	if ips, err := s.Resolver.LookupIPAddr(ctx, host); err != nil {
		fmt.Fprintf(&b, "resolve: failed (%v)", classDNS(err))
	} else if len(ips) == 0 {
		b.WriteString("resolve: no addresses")
	} else {
		var v4, v6 []string
		for _, ip := range ips {
			tag := ""
			if isPrivate(ip.IP) {
				private = true
				tag = " (private)"
			}
			if ip.IP.To4() != nil {
				v4 = append(v4, ip.IP.String()+tag)
			} else {
				v6 = append(v6, ip.IP.String()+tag)
			}
		}
		fmt.Fprintf(&b, "A=%s", strings.Join(v4, ","))
		if len(v6) > 0 {
			fmt.Fprintf(&b, " AAAA=%s", strings.Join(v6, ","))
		}
	}
	if cname, err := s.Resolver.LookupCNAME(ctx, host); err == nil && cname != "" && !strings.EqualFold(strings.TrimSuffix(cname, "."), host) {
		fmt.Fprintf(&b, " CNAME=%s", strings.TrimSuffix(cname, "."))
	}
	if mxs, err := s.Resolver.LookupMX(ctx, host); err == nil && len(mxs) > 0 {
		parts := make([]string, 0, len(mxs))
		for _, mx := range mxs {
			parts = append(parts, fmt.Sprintf("%d %s", mx.Pref, strings.TrimSuffix(mx.Host, ".")))
		}
		fmt.Fprintf(&b, " MX=[%s]", strings.Join(parts, ", "))
	}
	if txts, err := s.Resolver.LookupTXT(ctx, host); err == nil && len(txts) > 0 {
		fmt.Fprintf(&b, " TXT=%d record(s)", len(txts))
	}
	_, _ = s.Graph.RecordFact(ctx, s.TaskID, intentID, "dns: "+host, b.String(), "tool:enrich")

	// The probe: public answers only, https first with an http fallback -
	// the honest observation is what the host actually serves.
	if private {
		_, _ = s.Graph.RecordFact(ctx, s.TaskID, intentID, "http: "+host,
			"probe skipped: the host resolves into private space (the egress boundary would refuse it; the DNS fact above is the intel)",
			"tool:enrich")
		return
	}
	for _, scheme := range []string{"https", "http"} {
		res, err := s.Prober.Probe(ctx, scheme+"://"+host+"/")
		if err != nil {
			continue
		}
		var pb strings.Builder
		fmt.Fprintf(&pb, "%d GET %s", res.Status, res.FinalURL)
		if res.Title != "" {
			fmt.Fprintf(&pb, " title=%q", res.Title)
		}
		if res.Server != "" {
			fmt.Fprintf(&pb, " server=%s", res.Server)
		}
		fmt.Fprintf(&pb, " (%d bytes)", res.Bytes)
		_, _ = s.Graph.RecordFact(ctx, s.TaskID, intentID, "http: "+host, pb.String(), "tool:enrich")
		return
	}
	_, _ = s.Graph.RecordFact(ctx, s.TaskID, intentID, "http: "+host,
		"probe failed on https and http (the DNS fact above is the intel)", "tool:enrich")
}

// normalizeHost strips scheme, path, port and credentials from whatever the
// asset sink hands over (assets are hosts, URLs, or bare IPs).
func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil {
			host = u.Host
		}
	}
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || strings.ContainsAny(host, " \t") {
		return ""
	}
	return host
}

func isPrivate(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.IsPrivate() || v4.IsLoopback() || v4.IsLinkLocalUnicast()
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

// classDNS keeps resolve failures short and readable in the fact body.
func classDNS(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		switch {
		case dnsErr.IsNotFound:
			return "nxdomain"
		case dnsErr.IsTimeout:
			return "timeout"
		}
	}
	s := err.Error()
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}
