// Package oob implements the self-hosted out-of-band callback listener.
// The operator points a wildcard domain (or path) at the machine running
// rmw; canary URLs embed a unique ID and any callback that arrives is
// recorded against that ID. Modules inject canaries and poll for hits.
package oob

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Hit is one recorded callback.
type Hit struct {
	ID     string
	Path   string
	Query  string
	Source string
	At     time.Time
}

// Listener is the callback recorder.
type Listener struct {
	addr   string
	srv    *http.Server
	ln     net.Listener
	Domain string // canary domain (set by the runner); empty = path-form only

	mu   sync.Mutex
	hits map[string][]Hit
}

// New builds a listener bound to addr when started.
func New(addr string) *Listener {
	return &Listener{addr: addr, hits: map[string][]Hit{}}
}

// Start binds the port and serves in the background. The port must be
// reachable from the scanned target for callbacks to arrive.
func (l *Listener) Start() error {
	ln, err := net.Listen("tcp", l.addr)
	if err != nil {
		return fmt.Errorf("oob: listen %s: %w", l.addr, err)
	}
	l.ln = ln
	l.srv = &http.Server{Handler: l, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		_ = l.srv.Serve(ln)
	}()
	return nil
}

// Close stops the listener.
func (l *Listener) Close() {
	if l.srv != nil {
		_ = l.srv.Close()
	}
}

// Addr returns the bound address (useful with port 0 in tests).
func (l *Listener) Addr() string {
	if l.ln == nil {
		return l.addr
	}
	return l.ln.Addr().String()
}

// ServeHTTP records every request: the canary ID is either the first
// subdomain label of the Host header (when the Host matches the configured
// canary domain) or the first path segment (proxy form).
func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := ""
	host := r.Host
	if i := strings.Index(host, ":"); i >= 0 {
		host = host[:i]
	}
	if l.Domain != "" && strings.HasSuffix(host, "."+l.Domain) {
		id = strings.TrimSuffix(host, "."+l.Domain)
		if i := strings.LastIndex(id, "."); i >= 0 {
			id = id[i+1:] // nested subdomains keep the innermost label
		}
	}
	if id == "" {
		id = strings.Trim(r.URL.Path, "/")
		if i := strings.Index(id, "/"); i >= 0 {
			id = id[:i]
		}
	}
	hit := Hit{ID: id, Path: r.URL.Path, Query: r.URL.RawQuery, Source: r.RemoteAddr, At: time.Now()}
	l.mu.Lock()
	l.hits[hit.ID] = append(l.hits[hit.ID], hit)
	l.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte("zerqon oob\n"))
}

// Poll returns recorded hits for a canary ID. Nil-receiver safe: a
// listener that failed to start reads as "no callbacks" everywhere.
func (l *Listener) Poll(id string) []Hit {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Hit{}, l.hits[id]...)
}

// PollOOB implements core.OOBRecorder.
func (l *Listener) PollOOB(id string) []core.OOBHit {
	hits := l.Poll(id)
	if len(hits) == 0 {
		return nil
	}
	out := make([]core.OOBHit, 0, len(hits))
	for _, h := range hits {
		out = append(out, core.OOBHit{ID: h.ID, Source: h.Source,
			Detail: fmt.Sprintf("%s?%s", h.Path, h.Query), At: h.At})
	}
	return out
}

// NewCanary generates a unique canary ID.
func NewCanary() (string, error) {
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// CanaryURLs returns the two canary shapes for a domain: subdomain form
// (needs wildcard DNS) and path form (needs a reverse proxy or direct hit).
func CanaryURLs(domain, id string) (subdomain, pathURL string) {
	return fmt.Sprintf("http://%s.%s/", id, domain), fmt.Sprintf("http://%s/%s", domain, id)
}

// Wait polls for hits on any of the ids until the deadline; returns the
// ids that received at least one callback.
func (l *Listener) Wait(ctx context.Context, ids []string, d time.Duration) []string {
	deadline := time.Now().Add(d)
	for {
		for _, id := range ids {
			if len(l.Poll(id)) > 0 {
				return ids // any hit: the caller checks which id hit
			}
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
}
