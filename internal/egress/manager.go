package egress

// The manager turns the proxy into a per-task boundary (governance A2): an
// internal Docker network that has NO route to the outside, plus a proxy
// sidecar attached to that network AND to the default bridge. The worker can
// only reach the proxy; the proxy dials only allowlisted hosts with DNS
// pinned. Every decision lands in the task's audit file.
//
// Unlike the env-var proxy of the old NetAllowlist case, this cannot be
// walked around: the worker's network has no external gateway at all, so a
// tool that ignores HTTP_PROXY has nothing to ignore it with.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Default image / naming. The sidecar image is built once from
// containers/egress (see EnsureImage).
const (
	DefaultImage     = "zerqon-egress-proxy:dev"
	defaultPort      = "8790"
	defaultSocksPort = "8791"
	networkPrefix    = "zerqon-task-"
	proxyPrefix      = "zerqon-egress-"
	containerPrefix  = "zerqon"
)

// ErrNoImage is returned when the sidecar image is missing and could not be
// built. The caller decides the posture (fail or fall back with a warning).
var ErrNoImage = errors.New("egress: sidecar image missing (docker build -t " + DefaultImage + " -f containers/egress/Dockerfile .) or set ZERQON_WORKER_NET=open")

// CLIRunner is the docker-command seam (tests fake it).
type CLIRunner interface {
	// Output runs the docker CLI and returns combined output.
	Output(ctx context.Context, args ...string) ([]byte, error)
}

type cliRunner struct{ bin string }

func (c cliRunner) Output(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.bin, args...)
	return cmd.CombinedOutput()
}

// NewCLIRunner returns the docker-CLI runner ("docker").
func NewCLIRunner() CLIRunner { return cliRunner{bin: "docker"} }

// Manager owns per-task egress boundaries.
type Manager struct {
	Bin     string // docker binary override (tests)
	Image   string // default zerqon-egress-proxy:dev
	Runner  CLIRunner
	AuditFn func(taskID string) (string, error) // audit file path; default data/sandbox/audit/<id>/egress.jsonl

	mu    sync.Mutex
	live  map[string]*Task
	image bool // image verified this process
}

// NewManager builds a manager with docker-CLI defaults.
func NewManager() *Manager {
	return &Manager{Image: DefaultImage, Runner: NewCLIRunner()}
}

// Task is one live egress boundary.
type Task struct {
	ID      string
	Network string // docker network name
	Proxy   string // sidecar container name
	Addr    string // worker-visible HTTP proxy URL
	Socks   string // worker-visible SOCKS5 URL (same policy, second port)
	audit   *Audit
	mgr     *Manager

	// Live policy: the sidecar is RECREATED on every change, so the panel
	// owns the truth and the worker never talks to a management surface.
	// restartMu serializes mutations: two concurrent revokes must not
	// race two sidecar rebuilds.
	allow      []string
	deny       []string
	auditMount string
	restartMu  sync.Mutex
}

// AllowlistForTarget seeds the task's allowlist: the target host itself and
// its subdomains. Everything else is denied and audited until an operator
// widens it.
func AllowlistForTarget(target string) []string {
	host := strings.ToLower(strings.TrimSpace(target))
	host = strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://")
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if i := strings.LastIndex(host, "@"); i >= 0 { // strip user@host
		host = host[i+1:]
	}
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.Contains(host[i:], "]") { // strip port
		host = host[:i]
	}
	if host == "" {
		return nil
	}
	return []string{host, "*." + host}
}

// OperatorDeny returns the operator's deny rules (ZERQON_EGRESS_DENY). They
// apply to the sandbox proxy and to the in-process tools alike.
func OperatorDeny() []string { return splitEntries(os.Getenv("ZERQON_EGRESS_DENY")) }

// Start brings up the task's boundary: internal network + proxy sidecar.
// It is idempotent per task - a second Start returns the live Task.
func (m *Manager) Start(ctx context.Context, taskID string, allowlist []string) (*Task, error) {
	m.mu.Lock()
	if m.live == nil {
		m.live = map[string]*Task{}
	}
	if t, ok := m.live[taskID]; ok {
		m.mu.Unlock()
		return t, nil
	}
	runner := m.Runner
	if runner == nil {
		runner = NewCLIRunner()
	}
	m.mu.Unlock()

	if err := m.EnsureImage(ctx); err != nil {
		return nil, err
	}

	short := shortID(taskID)
	network := networkPrefix + short
	proxy := proxyPrefix + short

	// Internal network: create if missing (idempotent across resumes).
	if _, err := runner.Output(ctx, "network", "inspect", network); err != nil {
		cerr := createNetwork(ctx, runner, network, taskID)
		if cerr != nil {
			// The common cause is address-pool exhaustion: killed runs leave
			// their internal networks behind, and docker's default pools hold
			// a few dozen /24s. Sweep the orphans and retry once.
			removed := m.SweepOrphans(ctx)
			if cerr2 := createNetwork(ctx, runner, network, taskID); cerr2 != nil {
				return nil, fmt.Errorf("egress: create internal network %s: %v (orphan sweep removed %d networks; first failure: %v)", network, cerr2, len(removed), cerr)
			}
		}
	}

	auditPath, err := m.auditPath(taskID)
	if err != nil {
		return nil, err
	}
	audit, err := OpenAudit(auditPath)
	if err != nil {
		return nil, fmt.Errorf("egress: open audit file: %w", err)
	}

	// Windows: docker rejects a backslash RELATIVE path as a volume name
	// ("data\sandbox\audit\..." -> invalid characters) - the same class the
	// task-dir mount hit. An absolute forward-slash path is a valid bind
	// mount on every platform.
	auditMount := auditDir(auditPath)
	if abs, aerr := filepath.Abs(auditMount); aerr == nil {
		auditMount = filepath.ToSlash(abs)
	}

	// The never-seed: every docker subnet and gateway this proxy could
	// otherwise reach - its own task network, the default bridge, and any
	// other user-defined network on the host. The proxy refuses these
	// addresses even when a hostname in scope resolves to them, so a
	// worker can never walk from an allowed hostname onto the operator's
	// container infrastructure or the host itself.
	never := m.discoverNeverCIDRs(ctx, runner, network)

	// Deny rules from the panel's environment seed the task's tracked
	// deny list; runtime additions append to it (the sidecar is recreated
	// with the full list on every change).
	deny := OperatorDeny()

	if err := m.launchProxy(ctx, runner, network, proxy, taskID, auditMount, allowlist, deny, never, audit); err != nil {
		_ = audit.Close()
		return nil, err
	}

	t := &Task{
		ID: taskID, Network: network, Proxy: proxy,
		Addr:  "http://" + proxy + ":" + defaultPort,
		Socks: "socks5://" + proxy + ":" + defaultSocksPort,
		audit: audit, mgr: m,
		allow: append([]string(nil), allowlist...), deny: deny, auditMount: auditMount,
	}
	m.mu.Lock()
	if existing, ok := m.live[taskID]; ok { // a concurrent Start won
		m.mu.Unlock()
		t.close(runner, false)
		return existing, nil
	}
	m.live[taskID] = t
	m.mu.Unlock()
	return t, nil
}

// launchProxy starts (or restarts) the sidecar container: rm -f any stale
// one, run -d with the full policy env, dual-attach the bridge, wait for
// readiness. Shared by Start and the live-control path so a restart and a
// first start can never drift into different flags.
func (m *Manager) launchProxy(ctx context.Context, runner CLIRunner, network, proxy, taskID, auditMount string, allow, deny, never []string, audit *Audit) error {
	image := m.Image
	if image == "" {
		image = DefaultImage
	}
	// A stale sidecar from a crashed run (or the previous generation of a
	// restart) must not block the port binding.
	_, _ = runner.Output(ctx, "rm", "-f", proxy)
	if out, err := runner.Output(ctx, "run", "-d",
		"--name", proxy,
		"--label", "zerqon.task="+taskID,
		"--network", network,
		"-v", auditMount+":/audit",
		"-e", "ZERQON_EGRESS_ALLOW="+strings.Join(allow, ","),
		"-e", "ZERQON_NEVER_CIDRS="+strings.Join(never, ","),
		"-e", "ZERQON_EGRESS_DENY="+strings.Join(deny, ","),
		image,
		"-addr", ":"+defaultPort,
		"-socks", ":"+defaultSocksPort,
		"-audit", "/audit/egress.jsonl",
	); err != nil {
		return fmt.Errorf("egress: start proxy sidecar: %v: %s", err, tail(out))
	}
	// Dual-attach: the sidecar ALSO rides the default bridge, giving it a
	// default route and working upstream DNS (an internal-only network has
	// neither - observed live: "lookup ... server misbehaving"). The worker
	// stays internal-only; every proxy dial is still allowlist-gated and
	// DNS-pinned, so the bridge route belongs to the proxy, not the task.
	if _, err := runner.Output(ctx, "network", "connect", "bridge", proxy); err != nil {
		_, _ = runner.Output(ctx, "rm", "-f", proxy)
		return fmt.Errorf("egress: attach sidecar to the bridge: %v", err)
	}

	// Readiness: the proxy answers /healthz inside its own container.
	deadline := time.Now().Add(15 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		if _, err := runner.Output(ctx, "exec", proxy, "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:"+defaultPort+"/healthz"); err == nil {
			ready = true
			break
		}
		select {
		case <-ctx.Done():
			_, _ = runner.Output(context.WithoutCancel(ctx), "rm", "-f", proxy)
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	if !ready {
		// The container's own logs say WHY (missing flag, port bind, crash):
		// an opaque "never became ready" sent one operator hunting through
		// docker by hand.
		logs, _ := runner.Output(context.WithoutCancel(ctx), "logs", "--tail", "12", proxy)
		_, _ = runner.Output(context.WithoutCancel(ctx), "rm", "-f", proxy)
		if h := tail(logs); h != "" {
			return fmt.Errorf("egress: proxy sidecar never became ready: %s", h)
		}
		return fmt.Errorf("egress: proxy sidecar never became ready")
	}
	return nil
}

// restartProxy rebuilds the sidecar with the task's CURRENT policy. The
// panel owns the truth: the worker never reaches a management surface, so
// a change means a new container. In-flight tunnels drop - the next tool
// call dials through the fresh sidecar; the audit file (append-only, same
// mount) survives.
func (m *Manager) restartProxy(t *Task) error {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	runner := m.Runner
	if runner == nil {
		runner = NewCLIRunner()
	}
	// The never-seed is recomputed: docker subnets can change between the
	// first start and a mid-task change (a cohabiting stack came or went).
	never := m.discoverNeverCIDRs(context.Background(), runner, t.Network)
	return m.launchProxy(context.Background(), runner, t.Network, t.Proxy, t.ID, t.auditMount, t.allow, t.deny, never, t.audit)
}

// Allowlist returns a copy of the task's current allowlist.
func (t *Task) Allowlist() []string {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	return append([]string(nil), t.allow...)
}

// RevokeAllowed walks back one allowlist entry mid-task and rebuilds the
// sidecar. A revoked host's pinned addresses die with the old container.
func (t *Task) RevokeAllowed(entry string) error {
	entry = strings.ToLower(strings.TrimSpace(entry))
	if entry == "" {
		return errors.New("egress: empty revoke entry")
	}
	t.restartMu.Lock()
	kept := t.allow[:0]
	removed := false
	for _, have := range t.allow {
		if strings.EqualFold(strings.TrimSpace(have), entry) {
			removed = true
			continue
		}
		kept = append(kept, have)
	}
	if !removed {
		t.restartMu.Unlock()
		return fmt.Errorf("egress: %q is not on the task's allowlist", entry)
	}
	t.allow = kept
	t.restartMu.Unlock()
	return t.mgr.restartProxy(t)
}

// AddDenied appends one deny rule mid-task and rebuilds the sidecar. A deny
// beats the allowlist, so this walls off one host under an approved
// wildcard without revoking the whole approval.
func (t *Task) AddDenied(entry string) error {
	entry = strings.ToLower(strings.TrimSpace(entry))
	if entry == "" {
		return errors.New("egress: empty deny entry")
	}
	t.restartMu.Lock()
	for _, have := range t.deny {
		if strings.EqualFold(strings.TrimSpace(have), entry) {
			t.restartMu.Unlock()
			return nil // already denied
		}
	}
	t.deny = append(t.deny, entry)
	t.restartMu.Unlock()
	return t.mgr.restartProxy(t)
}

// AddAllowed widens the allowlist mid-task and rebuilds the sidecar: the
// grant side of live control, wired to the console's approval flow (an
// operator approving a call whose pinned host the seed allowlist did not
// cover). A host on the deny list stays denied - the proxy checks deny
// rules first, so a grant can never widen a walled-off host.
func (t *Task) AddAllowed(entry string) error {
	entry = strings.ToLower(strings.TrimSpace(entry))
	if entry == "" {
		return errors.New("egress: empty allow entry")
	}
	t.restartMu.Lock()
	for _, have := range t.allow {
		if strings.EqualFold(strings.TrimSpace(have), entry) {
			t.restartMu.Unlock()
			return nil // already allowed
		}
	}
	t.allow = append(t.allow, entry)
	t.restartMu.Unlock()
	return t.mgr.restartProxy(t)
}

// AllowlistCovers reports whether host is dialable under entries - the
// exact matching semantics the proxy applies (exact host, "*.suffix"
// wildcard, IP-literal normalization). Callers check this BEFORE granting,
// so an approval that adds nothing does not rebuild the sidecar.
func AllowlistCovers(entries []string, host string) bool {
	p := NewProxy(entries)
	return p.Allowed(host)
}

// Close tears the task's sidecar down and removes the network. Best effort:
// every failure is reported but never panics.
func (m *Manager) Close(taskID string) {
	m.mu.Lock()
	t := m.live[taskID]
	delete(m.live, taskID)
	runner := m.Runner
	if runner == nil {
		runner = NewCLIRunner()
	}
	m.mu.Unlock()
	if t == nil {
		return
	}
	t.close(runner, true)
}

// Close tears this task's boundary down through its OWNING manager. A fresh
// Manager instance cannot do this: its live map is empty, so a Close by
// taskID would silently no-op and leak the sidecar + network - which is
// exactly how 22 zerqon-egress containers piled up (every run end leaked
// one). The runner's CloseEgress must go through HERE.
func (t *Task) Close() {
	if t == nil || t.mgr == nil {
		return
	}
	t.mgr.Close(t.ID)
}

// Sweep force-removes every container and network labeled for the task -
// the kill switch for a crashed or refused run.
func (m *Manager) Sweep(ctx context.Context, taskID string) []string {
	runner := m.Runner
	if runner == nil {
		runner = NewCLIRunner()
	}
	var removed []string
	if out, err := runner.Output(ctx, "ps", "-aq", "--filter", "label=zerqon.task="+taskID); err == nil {
		for _, id := range strings.Fields(string(out)) {
			_, _ = runner.Output(ctx, "rm", "-f", id)
			removed = append(removed, id)
		}
	}
	short := shortID(taskID)
	if _, err := runner.Output(ctx, "network", "rm", networkPrefix+short); err == nil {
		removed = append(removed, networkPrefix+short)
	}
	return removed
}

// SweepOrphans removes zerqon-task-* internal networks with no attached
// containers. Campaigns killed before CloseEgress (process death, console
// restart, cancelled tests) leave their networks behind; docker's default
// address pools hold a few dozen /24s, so enough orphans exhaust the pool
// and every future "network create" fails. Returns the removed names.
func (m *Manager) SweepOrphans(ctx context.Context) []string {
	runner := m.Runner
	if runner == nil {
		runner = NewCLIRunner()
	}
	out, err := runner.Output(ctx, "network", "ls", "--format", "{{.Name}}", "--filter", "name="+networkPrefix)
	if err != nil {
		return nil // no daemon or no docker: nothing to sweep
	}
	var removed []string
	for _, name := range strings.Fields(string(out)) {
		if !strings.HasPrefix(name, networkPrefix) {
			continue
		}
		attached, ierr := runner.Output(ctx, "network", "inspect", name, "--format", "{{len .Containers}}")
		if ierr == nil && strings.TrimSpace(string(attached)) != "0" {
			continue // in use: leave it alone
		}
		if _, rmErr := runner.Output(ctx, "network", "rm", name); rmErr == nil {
			removed = append(removed, name)
		}
	}
	return removed
}

// createNetwork creates one internal task network with the task label.
func createNetwork(ctx context.Context, runner CLIRunner, network, taskID string) error {
	_, err := runner.Output(ctx, "network", "create",
		"--internal",
		"--label", "zerqon.task="+taskID,
		network)
	return err
}

// discoverNeverCIDRs collects every docker subnet and gateway the proxy
// could otherwise reach: the task's own network, the default bridge, and
// every other user-defined network on the host. The proxy refuses these
// addresses even when a hostname in scope resolves to them - a worker must
// never be able to walk from an allowed hostname onto the operator's
// container infrastructure or the host itself. Best effort: a network that
// cannot be inspected is skipped (the proxy's builtin never-list still
// covers loopback/link-local/private space).
func (m *Manager) discoverNeverCIDRs(ctx context.Context, runner CLIRunner, taskNetwork string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(cidr string) {
		if cidr == "" || seen[cidr] {
			return
		}
		seen[cidr] = true
		out = append(out, cidr)
	}
	for _, netName := range []string{taskNetwork, "bridge"} {
		raw, err := runner.Output(ctx, "network", "inspect", netName,
			"--format", "{{json .IPAM.Config}}")
		if err != nil {
			continue
		}
		for _, c := range parseIPAMConfig(raw) {
			add(c.Subnet)
			add(c.Gateway)
		}
	}
	// Every other user-defined network: a cohabiting compose stack or a
	// second console on the same daemon is infrastructure too.
	if names, err := runner.Output(ctx, "network", "ls",
		"--format", "{{.Name}}", "--filter", "type=custom"); err == nil {
		for _, name := range strings.Fields(string(names)) {
			if name == taskNetwork {
				continue // already added
			}
			raw, err := runner.Output(ctx, "network", "inspect", name,
				"--format", "{{json .IPAM.Config}}")
			if err != nil {
				continue
			}
			for _, c := range parseIPAMConfig(raw) {
				add(c.Subnet)
				add(c.Gateway)
			}
		}
	}
	return out
}

// ipamConfig is one entry of `docker network inspect` IPAM.Config.
type ipamConfig struct {
	Subnet  string `json:"Subnet"`
	Gateway string `json:"Gateway"`
}

func parseIPAMConfig(raw []byte) []ipamConfig {
	var cfgs []ipamConfig
	if err := json.Unmarshal(bytes.TrimSpace(raw), &cfgs); err != nil {
		return nil
	}
	return cfgs
}

// splitCIDRs splits a comma-separated CIDR list, dropping empty entries.
func splitCIDRs(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func splitEntries(s string) []string { return splitCIDRs(s) }

func (t *Task) close(runner CLIRunner, removeNetwork bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, _ = runner.Output(ctx, "rm", "-f", t.Proxy)
	if removeNetwork {
		_, _ = runner.Output(ctx, "network", "rm", t.Network)
	}
	_ = t.audit.Close()
}

// EnsureImage verifies the sidecar image exists, building it from
// containers/egress once if it does not.
func (m *Manager) EnsureImage(ctx context.Context) error {
	m.mu.Lock()
	if m.image {
		m.mu.Unlock()
		return nil
	}
	runner := m.Runner
	if runner == nil {
		runner = NewCLIRunner()
	}
	image := m.Image
	if image == "" {
		image = DefaultImage
	}
	m.mu.Unlock()

	if _, err := runner.Output(ctx, "image", "inspect", image); err == nil {
		// The image exists - but is it CURRENT? A stale image (built before
		// a flags/behavior change) kills every campaign with an opaque
		// readiness failure. Probe the container contract; a mismatch
		// rebuilds instead of failing at run time.
		if imageCurrent(ctx, runner, image) {
			m.mu.Lock()
			m.image = true
			m.mu.Unlock()
			return nil
		}
		log.Printf("egress: sidecar image %s predates the current container contract (wire %s) - rebuilding", image, WireVersion)
	}
	buildCtx := DefaultBuildCtx()
	out, err := runner.Output(ctx, "build", "-q", "-t", image, "-f", "containers/egress/Dockerfile", buildCtx)
	if err != nil {
		return ErrNoImage
	}
	_ = out
	m.mu.Lock()
	m.image = true
	m.mu.Unlock()
	return nil
}

// imageCurrent probes the image's sidecar binary with the container wire
// version: `docker run --rm image -version`. The old image exits nonzero
// (unknown flag) or answers with a stale version - both mean rebuild.
func imageCurrent(ctx context.Context, runner CLIRunner, image string) bool {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := runner.Output(ctx, "run", "--rm", image, "-version")
	return err == nil && strings.TrimSpace(string(out)) == WireVersion
}

// DefaultBuildCtx finds the docker build context for the sidecar image:
// the env override, then the working directory (dev runs from the repo
// root), then beside the executable (dist/zerqon.exe → repo root one level
// up), else "." (the historical default).
func DefaultBuildCtx() string {
	if v := strings.TrimSpace(os.Getenv("ZERQON_EGRESS_BUILDCTX")); v != "" {
		return v
	}
	if _, err := os.Stat(filepath.Join("containers", "egress", "Dockerfile")); err == nil {
		return "."
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, root := range []string{dir, filepath.Dir(dir)} {
			if _, err := os.Stat(filepath.Join(root, "containers", "egress", "Dockerfile")); err == nil {
				return root
			}
		}
	}
	return "."
}

func (m *Manager) auditPath(taskID string) (string, error) {
	fn := m.AuditFn
	if fn == nil {
		fn = func(id string) (string, error) {
			return filepath.Join("data", "sandbox", "audit", id, "egress.jsonl"), nil
		}
	}
	return fn(taskID)
}

func auditDir(path string) string {
	return filepath.Dir(path)
}

// shortID keeps docker names short and DNS-safe.
func shortID(id string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(id) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
		if b.Len() >= 12 {
			break
		}
	}
	if b.Len() == 0 {
		return "task"
	}
	return b.String()
}

func tail(out []byte) string {
	s := strings.TrimSpace(string(out))
	if len(s) > 200 {
		return s[len(s)-200:]
	}
	return s
}
