package egress

// Manager lifecycle over a fake docker CLI: the boundary is network +
// sidecar + audit, idempotent per task, and torn down on Close. The proxy
// tests cover enforcement semantics; these cover orchestration.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func mustParseURL(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil {
		panic(err)
	}
	return u
}

type fakeDocker struct {
	mu          sync.Mutex
	calls       [][]string
	netOK       bool              // network inspect succeeds
	imageOK     bool              // image inspect succeeds
	buildOK     bool              // image build succeeds
	execN       int               // exec attempts so far
	execOK      bool              // exec succeeds
	staleImage  bool              // the -version probe answers with a stale wire version
	netList     []string          // networks returned by `network ls`
	netAttached map[string]string // name -> attached-container count
}

func (f *fakeDocker) Output(_ context.Context, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, args)
	verb := args[0]
	switch verb {
	case "image":
		if len(args) > 1 && args[1] == "inspect" && !f.imageOK {
			return nil, errors.New("no such image")
		}
	case "build":
		if !f.buildOK {
			return nil, errors.New("build failed")
		}
	case "run":
		// The stale-image probe: a current binary prints the wire version;
		// a stale one answers with an old version (or errors - same effect).
		if len(args) > 0 && args[len(args)-1] == "-version" {
			if f.staleImage {
				return []byte("1"), nil
			}
			return []byte(WireVersion), nil
		}
	case "network":
		if len(args) > 1 && args[1] == "ls" {
			return []byte(strings.Join(f.netList, "\n")), nil
		}
		if len(args) > 1 && args[1] == "inspect" && f.netAttached != nil {
			for _, a := range args {
				if cnt, ok := f.netAttached[a]; ok {
					return []byte(cnt), nil
				}
			}
			return nil, errors.New("no such network")
		}
		if len(args) > 1 && args[1] == "inspect" && !f.netOK {
			return nil, errors.New("no such network")
		}
	case "exec":
		f.execN++
		if !f.execOK {
			return nil, errors.New("not ready")
		}
	}
	return []byte("ok"), nil
}

func (f *fakeDocker) did(verb string, name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c[0] == verb && len(c) > 0 {
			for _, a := range c {
				if a == name {
					return true
				}
			}
		}
	}
	return false
}

// removedNetwork reports whether `network rm <name>` was called.
func (f *fakeDocker) removedNetwork(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if len(c) >= 3 && c[0] == "network" && c[1] == "rm" && c[2] == name {
			return true
		}
	}
	return false
}

// TestSweepOrphansRemovesEmptyNetworks: killed campaigns leave their
// internal networks behind; the sweep removes only the EMPTY ones (an
// attached container means the boundary is live) and never touches foreign
// networks.
func TestSweepOrphansRemovesEmptyNetworks(t *testing.T) {
	fd := &fakeDocker{
		netList: []string{"zerqon-task-aaa", "zerqon-task-bbb", "bridge", "zerqon-task-ccc"},
		netAttached: map[string]string{
			"zerqon-task-aaa": "0", // orphan: removed
			"zerqon-task-bbb": "2", // live boundary: kept
			"zerqon-task-ccc": "0", // orphan: removed
			"bridge":          "1", // foreign: never inspected for removal
		},
	}
	m := newTestManager(t, fd)

	removed := m.SweepOrphans(context.Background())
	if len(removed) != 2 {
		t.Fatalf("removed = %v, want the two empty zerqon-task networks", removed)
	}
	if !fd.removedNetwork("zerqon-task-aaa") || !fd.removedNetwork("zerqon-task-ccc") {
		t.Fatalf("orphans were not removed: %v", removed)
	}
	if fd.removedNetwork("zerqon-task-bbb") {
		t.Fatal("a network with attached containers was removed")
	}
	if fd.removedNetwork("bridge") {
		t.Fatal("a foreign network was removed")
	}
}

// The self-healing path: a network create that fails (pool exhaustion) is
// followed by an orphan sweep and one retry.
func TestManagerStartSweepsAndRetriesOnCreateFailure(t *testing.T) {
	fd := &fakeDocker{
		netOK:       false, // network inspect fails -> create runs
		imageOK:     true,
		execOK:      true,
		netList:     []string{"zerqon-task-old"},
		netAttached: map[string]string{"zerqon-task-old": "0"},
	}
	// First create fails (pool exhausted), the retry succeeds.
	m := newTestManager(t, fd)
	createAttempts := 0
	// Wrap the runner: fail the first create, then succeed.
	m.Runner = runnerFunc(func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "network" && args[1] == "create" {
			createAttempts++
			if createAttempts == 1 {
				return nil, errors.New("all predefined address pools have been fully subnetted")
			}
		}
		return fd.Output(ctx, args...)
	})

	task, err := m.Start(context.Background(), "task-sweep-1", AllowlistForTarget("https://t.example"))
	if err != nil {
		t.Fatalf("start after sweep+retry: %v", err)
	}
	if task == nil || task.Network == "" {
		t.Fatalf("task: %+v", task)
	}
	if createAttempts != 2 {
		t.Fatalf("network create attempts = %d, want 2 (fail, then retry after the sweep)", createAttempts)
	}
	if !fd.removedNetwork("zerqon-task-old") {
		t.Fatal("the orphan was not swept before the retry")
	}
	// Release the audit file so the test's TempDir cleanup can remove it.
	m.Close("task-sweep-1")
}

type runnerFunc func(ctx context.Context, args ...string) ([]byte, error)

func (f runnerFunc) Output(ctx context.Context, args ...string) ([]byte, error) {
	return f(ctx, args...)
}

func newTestManager(t *testing.T, fd *fakeDocker) *Manager {
	t.Helper()
	m := NewManager()
	m.Runner = fd
	m.AuditFn = func(id string) (string, error) {
		return filepath.Join(t.TempDir(), id, "egress.jsonl"), nil
	}
	return m
}

func TestTaskLiveControlRebuildsSidecar(t *testing.T) {
	f := &fakeDocker{imageOK: true, netOK: true, buildOK: true, execOK: true}
	m := &Manager{Image: "img", Runner: f, AuditFn: func(string) (string, error) {
		return filepath.Join(t.TempDir(), "egress.jsonl"), nil
	}}
	task, err := m.Start(context.Background(), "task-ctl", []string{"a.test", "b.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close("task-ctl") // release the audit file before TempDir cleanup
	runs := func() int {
		n := 0
		for _, c := range f.calls {
			if c[0] != "run" {
				continue
			}
			probe := false // the stale-image version probe is not a sidecar run
			for _, a := range c {
				if a == "-version" {
					probe = true
				}
			}
			if !probe {
				n++
			}
		}
		return n
	}
	before := runs()
	if before != 1 {
		t.Fatalf("initial sidecar runs = %d, want 1", before)
	}

	// Revoke one entry: the sidecar is rebuilt with the smaller allowlist.
	if err := task.RevokeAllowed("a.test"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if runs() != 2 {
		t.Fatalf("revoke did not rebuild the sidecar (runs=%d)", runs())
	}
	if got := task.Allowlist(); len(got) != 1 || got[0] != "b.test" {
		t.Fatalf("allowlist after revoke = %v", got)
	}
	var allowEnv string
	for _, c := range f.calls {
		if c[0] == "run" {
			for _, a := range c {
				if strings.HasPrefix(a, "ZERQON_EGRESS_ALLOW=") {
					allowEnv = a
				}
			}
		}
	}
	if !strings.Contains(allowEnv, "b.test") || strings.Contains(allowEnv, "a.test") {
		t.Fatalf("rebuilt sidecar allowlist env = %q", allowEnv)
	}

	// Deny a host under the surviving entry: rebuilt with the deny rule.
	if err := task.AddDenied("sub.b.test"); err != nil {
		t.Fatalf("deny: %v", err)
	}
	if runs() != 3 {
		t.Fatalf("deny did not rebuild the sidecar (runs=%d)", runs())
	}

	// A revoke of an absent entry refuses without rebuilding.
	if err := task.RevokeAllowed("never-allowed.test"); err == nil {
		t.Fatal("revoking an absent entry must fail")
	}
	if runs() != 3 {
		t.Fatalf("failed revoke rebuilt the sidecar (runs=%d)", runs())
	}
}

// TestTaskLiveGrantWidensAllowlist: the grant side of live control - an
// operator approval covering a host the seed did not name widens the
// allowlist and rebuilds the sidecar; a duplicate grant is a no-op.
func TestTaskLiveGrantWidensAllowlist(t *testing.T) {
	f := &fakeDocker{imageOK: true, netOK: true, buildOK: true, execOK: true}
	m := &Manager{Image: "img", Runner: f, AuditFn: func(string) (string, error) {
		return filepath.Join(t.TempDir(), "egress.jsonl"), nil
	}}
	task, err := m.Start(context.Background(), "task-grant", []string{"a.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close("task-grant")
	runs := func() int {
		n := 0
		for _, c := range f.calls {
			if c[0] == "run" {
				probe := false
				for _, a := range c {
					if a == "-version" {
						probe = true
					}
				}
				if !probe {
					n++
				}
			}
		}
		return n
	}
	if runs() != 1 {
		t.Fatalf("initial sidecar runs = %d, want 1", runs())
	}

	if err := task.AddAllowed("c.test"); err != nil {
		t.Fatalf("grant: %v", err)
	}
	if runs() != 2 {
		t.Fatalf("grant did not rebuild the sidecar (runs=%d)", runs())
	}
	got := task.Allowlist()
	if len(got) != 2 || got[0] != "a.test" || got[1] != "c.test" {
		t.Fatalf("allowlist after grant = %v", got)
	}
	var allowEnv string
	for _, c := range f.calls {
		if c[0] == "run" {
			for _, a := range c {
				if strings.HasPrefix(a, "ZERQON_EGRESS_ALLOW=") {
					allowEnv = a
				}
			}
		}
	}
	if !strings.Contains(allowEnv, "c.test") {
		t.Fatalf("rebuilt sidecar allowlist env = %q", allowEnv)
	}

	// A duplicate grant changes nothing and rebuilds nothing.
	if err := task.AddAllowed("c.test"); err != nil {
		t.Fatalf("duplicate grant: %v", err)
	}
	if runs() != 2 {
		t.Fatalf("duplicate grant rebuilt the sidecar (runs=%d)", runs())
	}
	if err := task.AddAllowed(""); err == nil {
		t.Fatal("empty grant must fail")
	}
}

// TestAllowlistCovers matches the proxy's own semantics: exact hosts,
// dot-bounded wildcards (bare domain included), IP normalization - and
// nothing else.
func TestAllowlistCovers(t *testing.T) {
	entries := []string{"a.test", "*.b.test", "10.0.0.5"}
	cases := []struct {
		host string
		want bool
	}{
		{"a.test", true},
		{"A.TEST.", true},
		{"sub.a.test", false}, // exact entries do not cover subdomains
		{"b.test", true},      // wildcard covers the bare domain
		{"x.b.test", true},
		{"xb.test", false},
		{"10.0.0.5", true},
		{"c.test", false},
	}
	for _, tc := range cases {
		if got := AllowlistCovers(entries, tc.host); got != tc.want {
			t.Errorf("AllowlistCovers(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestManagerStartBringsUpBoundary(t *testing.T) {
	fd := &fakeDocker{netOK: false, imageOK: true, execOK: true}
	m := newTestManager(t, fd)

	short := shortID("task-abcdef-1234")
	task, err := m.Start(context.Background(), "task-abcdef-1234", AllowlistForTarget("https://linkguard-ph.vercel.app"))
	if err != nil {
		t.Fatal(err)
	}
	if task.Network != "zerqon-task-"+short {
		t.Fatalf("network = %s", task.Network)
	}
	if task.Proxy != "zerqon-egress-"+short {
		t.Fatalf("proxy = %s", task.Proxy)
	}
	if task.Addr != "http://zerqon-egress-"+short+":8790" {
		t.Fatalf("addr = %s", task.Addr)
	}
	// The network is internal and labeled.
	if !fd.did("network", "--internal") || !fd.did("network", "zerqon.task=task-abcdef-1234") {
		fd.mu.Lock()
		var dump []string
		for _, c := range fd.calls {
			dump = append(dump, strings.Join(c, " "))
		}
		fd.mu.Unlock()
		t.Fatalf("network not created internal/labeled; calls:\n%s", strings.Join(dump, "\n"))
	}
	// The sidecar rides the task network and mounts the audit file.
	onTaskNet, allowPassed := false, false
	for _, c := range fd.calls {
		if c[0] != "run" {
			continue
		}
		for _, a := range c {
			if a == "zerqon-task-"+short {
				onTaskNet = true
			}
			if strings.HasPrefix(a, "ZERQON_EGRESS_ALLOW=linkguard-ph.vercel.app,*.linkguard-ph.vercel.app") {
				allowPassed = true
			}
		}
	}
	if !onTaskNet {
		t.Fatal("sidecar not attached to the task network")
	}
	if !allowPassed {
		t.Fatal("allowlist not passed to the sidecar")
	}
	// Dual-attach: the sidecar's own DNS/dials ride the bridge (an
	// internal-only network has no upstream DNS - observed live).
	if !fd.did("network", "connect") || !fd.did("network", "bridge") {
		t.Fatal("sidecar not dual-attached to the bridge")
	}
	// Close removes the sidecar and the network.
	m.Close("task-abcdef-1234")
	if !fd.did("rm", "zerqon-egress-"+short) || !fd.did("network", "rm") {
		t.Fatal("Close did not tear the boundary down")
	}
}

func TestManagerStartIsIdempotent(t *testing.T) {
	fd := &fakeDocker{netOK: true, imageOK: true, execOK: true}
	m := newTestManager(t, fd)
	first, err := m.Start(context.Background(), "task-x", nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.Start(context.Background(), "task-x", nil)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("second Start returned a different boundary")
	}
	m.Close("task-x")
}

func TestManagerImageMissingFailsWithBuildHint(t *testing.T) {
	fd := &fakeDocker{imageOK: false, buildOK: false}
	m := newTestManager(t, fd)
	if _, err := m.Start(context.Background(), "task-y", nil); !errors.Is(err, ErrNoImage) {
		t.Fatalf("err = %v, want ErrNoImage", err)
	}
}

// A stale sidecar image (built before a flags/behavior change) must be
// rebuilt at Start, not discovered as an opaque readiness failure mid-run:
// observed live, an 11-day-old image without -socks killed every campaign
// with "sidecar never became ready".
func TestStaleSidecarImageRebuildsBeforeStart(t *testing.T) {
	fd := &fakeDocker{imageOK: true, netOK: true, buildOK: true, execOK: true, staleImage: true}
	m := &Manager{Image: "img", Runner: fd, AuditFn: func(string) (string, error) {
		return filepath.Join(t.TempDir(), "egress.jsonl"), nil
	}}
	if _, err := m.Start(context.Background(), "task-stale", []string{"a.test"}); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer m.Close("task-stale")
	if !fd.did("build", "img") {
		t.Fatal("stale image was not rebuilt")
	}
}

// A current image is used as-is: no rebuild on the hot path.
func TestCurrentSidecarImageSkipsRebuild(t *testing.T) {
	fd := &fakeDocker{imageOK: true, netOK: true, buildOK: true, execOK: true}
	m := &Manager{Image: "img", Runner: fd, AuditFn: func(string) (string, error) {
		return filepath.Join(t.TempDir(), "egress.jsonl"), nil
	}}
	if _, err := m.Start(context.Background(), "task-fresh", []string{"a.test"}); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer m.Close("task-fresh")
	if fd.did("build", "img") {
		t.Fatal("current image was rebuilt")
	}
}

func TestManagerSweepRemovesLabeledContainers(t *testing.T) {
	// A scripted runner whose ps output lists two container ids.
	fd2 := &scriptedDocker{responses: map[string]fakeResp{
		"ps": {out: []byte("abc123\ndef456\n")},
	}}
	m2 := &Manager{Runner: fd2}
	removed := m2.Sweep(context.Background(), "t1")
	if len(removed) != 3 { // two containers + the network
		t.Fatalf("sweep removed %v", removed)
	}
	if !fd2.did("rm", "abc123") || !fd2.did("rm", "def456") || !fd2.did("network", "rm") {
		t.Fatal("sweep did not remove the listed containers")
	}
}

type fakeResp struct {
	out []byte
	err error
}

// scriptedDocker answers per-verb.
type scriptedDocker struct {
	responses map[string]fakeResp
	mu        sync.Mutex
	calls     [][]string
}

func (s *scriptedDocker) Output(_ context.Context, args ...string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, args)
	if r, ok := s.responses[args[0]]; ok {
		return r.out, r.err
	}
	return []byte("ok"), nil
}

func (s *scriptedDocker) did(verb, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.calls {
		if c[0] != verb {
			continue
		}
		for _, a := range c {
			if a == name {
				return true
			}
		}
	}
	return false
}

func TestAllowlistForTarget(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"https://linkguard-ph.vercel.app", []string{"linkguard-ph.vercel.app", "*.linkguard-ph.vercel.app"}},
		{"http://Example.com:8443/path?q=1", []string{"example.com", "*.example.com"}},
		{"user@host.example.net", []string{"host.example.net", "*.host.example.net"}},
		{"", nil},
	}
	for _, tc := range cases {
		got := AllowlistForTarget(tc.in)
		if len(got) != len(tc.want) {
			t.Fatalf("%q: got %v want %v", tc.in, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("%q: got %v want %v", tc.in, got, tc.want)
			}
		}
	}
}

func TestHealthzAnswersDirectRequestsOnly(t *testing.T) {
	p := NewProxy(nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d", rec.Code)
	}
	// A proxied absolute-form request for /healthz is NOT the health path:
	// it must hit the allowlist (deny all) instead of looping.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "http://example.com/healthz", nil)
	p.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("proxied /healthz = %d, want 403", rec2.Code)
	}
}

func TestProxyDeniesAndAudits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit", "egress.jsonl")
	audit, err := OpenAudit(path)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	p := NewProxy([]string{"allowed.example.com"})
	p.Audit = audit

	// CONNECT to a non-allowlisted host: 403 + deny line. Authority-form
	// target, as a real proxy client sends it.
	rec := httptest.NewRecorder()
	req := &http.Request{
		Method: http.MethodConnect,
		Host:   "evil.example.com:443",
		URL:    mustParseURL("https://evil.example.com:443"),
	}
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("connect = %d, want 403", rec.Code)
	}
	if len(p.Violations()) == 0 {
		t.Fatal("violation not recorded")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"kind":"deny"`) || !strings.Contains(string(b), "evil.example.com") {
		t.Fatalf("audit line missing: %s", b)
	}

	// AddAllowed at runtime opens the host.
	p.AddAllowed("evil.example.com")
	if !p.Allowed("evil.example.com") {
		t.Fatal("AddAllowed did not take effect")
	}
	// Duplicates collapse.
	p.AddAllowed("evil.example.com")
	if len(p.Allowlist) != 2 {
		t.Fatalf("allowlist grew to %v", p.Allowlist)
	}
}

// TestTaskCloseGoesThroughOwningManager pins the egress leak: CloseEgress
// used to build a FRESH Manager whose live map was empty, so Close-by-id
// silently no-opped and every run end leaked the sidecar + its network
// (22 zerqon-egress containers accumulated across campaigns and test runs).
// The Task must tear down through its OWNING manager.
func TestTaskCloseGoesThroughOwningManager(t *testing.T) {
	fd := &fakeDocker{netOK: false, imageOK: true, execOK: true}
	m := newTestManager(t, fd)

	task, err := m.Start(context.Background(), "task-close-regression", AllowlistForTarget("https://target.example"))
	if err != nil {
		t.Fatal(err)
	}

	// What CloseEgress does: close the Task handle it holds (never a fresh
	// manager instance).
	task.Close()

	if !fd.did("rm", task.Proxy) {
		t.Fatalf("sidecar %s was not removed", task.Proxy)
	}
	if !fd.removedNetwork(task.Network) {
		t.Fatalf("network %s was not removed", task.Network)
	}

	// A second Close is a safe no-op (the live entry is already gone and
	// the docker calls are best-effort rm -f / network rm).
	task.Close()
}
