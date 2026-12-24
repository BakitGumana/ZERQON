package agent

// Frontier (v3 C2): the agent's memory. Every candidate request - seeded
// from findings, proposed by the model as a follow-up, or imported later -
// waits here with its depth and provenance. Pop yields the next probe;
// the tried set spans the WHOLE run so no source can double-propose a
// request. Rejections are statuses, not errors: a skipped candidate is
// logged and fed back, never a refusal path (v3 prime directive).
//
// The frontier lives in memory and checkpoints to scan metadata every
// 10 steps; Options.Resume restores it.

import (
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Candidate is one queued request. Depth 0 = seeded/free proposals;
// depth grows with each hop away from a parent (frontier-popped probes
// spawn their follow-ups at depth+1).
type Candidate struct {
	URL     string            `json:"url"`
	Method  string            `json:"method,omitempty"` // "" = GET
	Depth   int               `json:"depth"`
	Parent  string            `json:"parent,omitempty"` // probe URL that produced this candidate
	Source  string            `json:"source"`           // finding | model | delta | template | spec | signal | form
	Reason  string            `json:"reason,omitempty"`
	Pinned  bool              `json:"pinned,omitempty"`
	Headers map[string]string `json:"headers,omitempty"` // spec/template headers (credential-stripped)
}

// Push statuses - all non-errors: the caller logs and moves on.
const (
	Queued       = "queued"
	SkipTried    = "tried"        // already dispatched this run
	SkipTooDeep  = "too-deep"     // depth cap exceeded
	SkipCapped   = "capped"       // parent hit its branch budget
	SkipFrontier = "unfrontiered" // malformed (no URL)
)

// Frontier defaults. Both are operator-adjustable per run (Options).
const (
	DefaultDepthCap     = 3
	DefaultBranchBudget = 8
)

// frontierSnapshot is the checkpoint shape (marshal → scan metadata).
type frontierSnapshot struct {
	Queue  []Candidate    `json:"queue"`
	Tried  []string       `json:"tried"`
	Branch map[string]int `json:"branch,omitempty"`
}

// Frontier is the agent's candidate queue + whole-run tried set.
type Frontier struct {
	mu           sync.Mutex
	queue        []Candidate
	tried        map[string]bool
	born         map[string]bool // every URL ever pushed (queued or tried) - the grounding surface (v4 D)
	branch       map[string]int  // parent probe URL → follow-ups spawned
	depthCap     int
	branchBudget int
}

// NewFrontier builds a frontier; zero caps normalize to the defaults.
func NewFrontier(depthCap, branchBudget int) *Frontier {
	if depthCap <= 0 {
		depthCap = DefaultDepthCap
	}
	if branchBudget <= 0 {
		branchBudget = DefaultBranchBudget
	}
	return &Frontier{
		tried:        map[string]bool{},
		born:         map[string]bool{},
		branch:       map[string]int{},
		depthCap:     depthCap,
		branchBudget: branchBudget,
	}
}

// Push enqueues one candidate unless the whole-run tried set, the depth
// cap or the parent's branch budget already covers it. Returns the status
// ("queued" or one of the Skip* values).
func (f *Frontier) Push(c Candidate) string {
	if c.Method == "" {
		c.Method = "GET"
	}
	key, err := core.RequestKey(c.Method, c.URL)
	if err != nil || c.URL == "" {
		return SkipFrontier
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tried[key] {
		return SkipTried
	}
	if c.Depth > f.depthCap {
		return SkipTooDeep
	}
	if c.Parent != "" && f.branch[c.Parent] >= f.branchBudget {
		return SkipCapped
	}
	f.tried[key] = true
	if f.born == nil {
		f.born = map[string]bool{}
	}
	if pu, perr := url.Parse(c.URL); perr == nil {
		f.born[strings.TrimRight(pu.Scheme+"://"+pu.Host+pu.Path, "/")] = true
	}
	if c.Parent != "" {
		f.branch[c.Parent]++
	}
	f.queue = append(f.queue, c)
	return Queued
}

// KnownPaths returns every path the frontier has seen pushed (queued or
// tried) - the grounding surface for model proposals (v4 D).
func (f *Frontier) KnownPaths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.born))
	for k := range f.born {
		out = append(out, k)
	}
	return out
}

// SeedKnown records a URL as OBSERVED (crawl-discovered) without queueing
// or trying it: the grounding surface grows, the model can still propose
// the path fresh (v4 D).
func (f *Frontier) SeedKnown(rawURL string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.born == nil {
		f.born = map[string]bool{}
	}
	if pu, perr := url.Parse(rawURL); perr == nil {
		f.born[strings.TrimRight(pu.Scheme+"://"+pu.Host+pu.Path, "/")] = true
	}
}

// Pop yields the next probe: pinned candidates first (operator-steered),
// then FIFO. The popped candidate is marked tried - it never re-queues,
// even if its dispatch is later skipped.
func (f *Frontier) Pop() (Candidate, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.queue) == 0 {
		return Candidate{}, false
	}
	// pinned first, stable: the operator's steer jumps the queue
	for i, c := range f.queue {
		if c.Pinned {
			c := f.queue[i]
			f.queue = append(f.queue[:i], f.queue[i+1:]...)
			return c, true
		}
	}
	c := f.queue[0]
	f.queue = f.queue[1:]
	return c, true
}

// Tried reports whether a request was already dispatched (or queued) this
// run - the model's repeat-proposals are logged as skipped, not re-sent.
func (f *Frontier) Tried(method, rawURL string) bool {
	key, err := core.RequestKey(method, rawURL)
	if err != nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tried[key]
}

// MarkDispatched records a request as seen without queueing it - the
// model's free proposals enter the tried set the moment they dispatch,
// so a repeat proposal is caught by Tried on the next step.
func (f *Frontier) MarkDispatched(method, rawURL string) {
	key, err := core.RequestKey(method, rawURL)
	if err != nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tried[key] = true
}

// Pin moves every queued candidate whose URL contains one of the given
// fragments to the front (pinned), preserving relative order. Returns the
// number of candidates pinned.
func (f *Frontier) Pin(urlFragments []string) int {
	if len(urlFragments) == 0 {
		return 0
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	match := func(u string) bool {
		for _, frag := range urlFragments {
			if frag != "" && strings.Contains(u, frag) {
				return true
			}
		}
		return false
	}
	n := 0
	var pinned, rest []Candidate
	for _, c := range f.queue {
		if !c.Pinned && match(c.URL) {
			c.Pinned = true
			n++
		}
		if c.Pinned {
			pinned = append(pinned, c)
		} else {
			rest = append(rest, c)
		}
	}
	f.queue = append(pinned, rest...)
	sort.SliceStable(f.queue, func(i, j int) bool { return f.queue[i].Pinned && !f.queue[j].Pinned })
	return n
}

// Len reports the queued (not yet dispatched) candidate count.
func (f *Frontier) Len() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.queue)
}

// Peek returns up to n queued candidates in pop order (pinned first)
// WITHOUT dispatching them - the model's view of the frontier.
func (f *Frontier) Peek(n int) []Candidate {
	f.mu.Lock()
	defer f.mu.Unlock()
	if n <= 0 || len(f.queue) == 0 {
		return nil
	}
	ordered := make([]Candidate, 0, len(f.queue))
	for _, c := range f.queue {
		if c.Pinned {
			ordered = append(ordered, c)
		}
	}
	for _, c := range f.queue {
		if !c.Pinned {
			ordered = append(ordered, c)
		}
	}
	if len(ordered) > n {
		ordered = ordered[:n]
	}
	return ordered
}

// Snapshot marshals the queue + tried set for the checkpoint.
func (f *Frontier) Snapshot() ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	snap := frontierSnapshot{Queue: f.queue, Branch: f.branch}
	for k := range f.tried {
		snap.Tried = append(snap.Tried, k)
	}
	return json.Marshal(snap)
}

// Restore replaces the frontier with a checkpoint (Options.Resume).
func (f *Frontier) Restore(b []byte) error {
	var snap frontierSnapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queue = snap.Queue
	f.branch = snap.Branch
	if f.branch == nil {
		f.branch = map[string]int{}
	}
	f.tried = map[string]bool{}
	for _, k := range snap.Tried {
		f.tried[k] = true
	}
	return nil
}
