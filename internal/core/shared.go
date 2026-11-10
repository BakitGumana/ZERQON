package core

import (
	"sync"
	"sync/atomic"
)

// ScanShared is scratch space modules use to share discoveries within one
// scan (e.g. crawl feeds discovered URLs/params to the injection modules).
type ScanShared struct {
	mu       sync.Mutex
	pages    map[string]bool
	params   map[string][]string // url path -> parameter names
	requests int64               // atomic: total budgeted requests across modules
	encLevel int32               // atomic: waf-adapt escalation ladder index
}

// EscalateEncoding bumps the waf-adapt ladder after a blocked probe.
func (s *ScanShared) EscalateEncoding() {
	atomic.AddInt32(&s.encLevel, 1)
}

// CurEncodingLevel returns the current ladder index.
func (s *ScanShared) CurEncodingLevel() int {
	return int(atomic.LoadInt32(&s.encLevel))
}

// IncRequests bumps the scan-wide request counter and returns the new total.
func (s *ScanShared) IncRequests() int64 {
	return atomic.AddInt64(&s.requests, 1)
}

// TotalRequests returns the scan-wide request count so far.
func (s *ScanShared) TotalRequests() int64 {
	return atomic.LoadInt64(&s.requests)
}

func NewScanShared() *ScanShared {
	return &ScanShared{pages: map[string]bool{}, params: map[string][]string{}}
}

func (s *ScanShared) AddPage(u string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pages[u] = true
}

func (s *ScanShared) AddParams(u string, names ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.params[u]
	for _, n := range names {
		m = append(m, n)
	}
	s.params[u] = m
}

// Pages returns a snapshot of discovered URLs.
func (s *ScanShared) Pages() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.pages))
	for u := range s.pages {
		out = append(out, u)
	}
	return out
}

// Params returns a snapshot of url -> parameter names.
func (s *ScanShared) Params() map[string][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string][]string, len(s.params))
	for k, v := range s.params {
		out[k] = append([]string{}, v...)
	}
	return out
}
