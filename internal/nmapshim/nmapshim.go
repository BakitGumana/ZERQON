// Package nmapshim is the worker's nmap: a TCP connect-scan front end whose
// every dial rides the task's egress proxy. The stock nmap ignores
// ALL_PROXY and the worker has no other route out, so /usr/local/bin/nmap
// is this shim - raw-packet modes are refused (the worker has no raw-socket
// caps anyway), every connect is a SOCKS5 CONNECT through the proxy, and a
// port the proxy refuses reports INCONCLUSIVE, never closed: through a
// policy boundary, "refused by the proxy", "closed" and "unreachable" look
// identical, and claiming one of them would be evidence the shim does not
// have.
package nmapshim

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Bounds: a scan through a policy proxy must not become a scan around it.
const (
	maxConnects   = 1024             // connects per run
	defaultFlight = 16               // concurrent connects
	serialFlight  = 1                // -T0..-T2: one at a time (low-noise pacing)
	connTimeout   = 10 * time.Second // per connect
	runTimeout    = 5 * time.Minute  // per run
)

// defaultPorts stands in for nmap's services-file top-1000 (the shim does
// not carry that database): the ports an HTTP-era target actually answers.
var defaultPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
	631, 993, 995, 1080, 1433, 1521, 2049, 2181, 2375, 2376, 3000, 3306,
	3389, 4443, 5000, 5432, 5555, 5601, 5900, 5984, 6379, 6443, 8000, 8008,
	8009, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300, 11211, 27017,
}

// refusedFlag is a usage error: argv named something the shim will not run.
var refusedFlag = errors.New("refused flag")

// Options is one parsed scan request.
type Options struct {
	Targets      []string
	Ports        []int
	OutXML       string
	OpenOnly     bool
	Verbose      bool
	InFlight     int
	MaxConnects  int
	ConnTimeout  time.Duration
	TotalTimeout time.Duration
	Version      bool
	OriginalArgs string
}

// PortResult is one probe outcome. Open is a fact; anything else is
// inconclusive (a proxy policy boundary cannot distinguish closed from
// filtered from unreachable, and the shim will not pretend it can).
type PortResult struct {
	Target string
	Port   int
	Open   bool
}

// Result is what Run produced.
type Result struct {
	Text     string
	XML      string
	Open     int
	Inconcl  int
	ExitCode int
}

// ParseArgv turns an nmap-style argv into Options. Everything outside the
// accepted set is refused BY NAME - the model must see why its scan did not
// run, not watch it vanish.
func ParseArgv(argv []string) (*Options, error) {
	o := &Options{
		InFlight:     defaultFlight,
		MaxConnects:  maxConnects,
		ConnTimeout:  connTimeout,
		TotalTimeout: runTimeout,
		OriginalArgs: strings.Join(argv, " "),
	}
	accepted := "-sT -Pn -n -6 --open -v --reason --unprivileged -T <n> -p <spec> -oN <file> -oX <file> --version"
	var ports string
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "-sT", a == "-Pn", a == "-n", a == "-6", a == "--open",
			a == "--reason", a == "--unprivileged":
			if a == "--open" {
				o.OpenOnly = true
			}
		case a == "-v" || strings.HasPrefix(a, "-v") && len(a) <= 4 && isDigits(a[2:]):
			o.Verbose = true
		case a == "--version":
			o.Version = true
		case strings.HasPrefix(a, "-T") && len(a) == 3 && a[2] >= '0' && a[2] <= '5':
			if a[2] < '3' {
				o.InFlight = serialFlight // low-noise pacing: one at a time
			}
		case a == "-p" || a == "--ports":
			i++
			if i >= len(argv) {
				return nil, fmt.Errorf("%w: -p needs a port spec", refusedFlag)
			}
			ports = argv[i]
		case a == "-oN" || a == "-oX":
			i++
			if i >= len(argv) {
				return nil, fmt.Errorf("%w: %s needs a file path", refusedFlag, a)
			}
			if a == "-oX" {
				o.OutXML = argv[i]
			}
		case strings.HasPrefix(a, "-p"):
			ports = strings.TrimPrefix(a, "-p")
		default:
			if strings.HasPrefix(a, "-") {
				return nil, fmt.Errorf("%w: %s is not supported by the proxy-routed connect scanner (accepted: %s)", refusedFlag, a, accepted)
			}
			if err := checkTarget(a); err != nil {
				return nil, err
			}
			o.Targets = append(o.Targets, strings.ToLower(strings.Trim(a, "[]")))
		}
	}
	if o.Version {
		return o, nil
	}
	if len(o.Targets) == 0 {
		return nil, fmt.Errorf("%w: no targets given", refusedFlag)
	}
	if ports == "" {
		o.Ports = append([]int(nil), defaultPorts...)
	} else {
		p, err := parsePorts(ports)
		if err != nil {
			return nil, err
		}
		o.Ports = p
	}
	if len(o.Ports) > o.MaxConnects/len(o.Targets) || len(o.Ports)*len(o.Targets) > o.MaxConnects {
		return nil, fmt.Errorf("%w: %d connects exceed the %d-per-run ceiling (fewer ports or targets)", refusedFlag, len(o.Ports)*len(o.Targets), o.MaxConnects)
	}
	sort.Ints(o.Ports)
	return o, nil
}

// checkTarget refuses the expansions a proxy-routed scan must never do: a
// CIDR or dash range fans out through the policy boundary one connect at a
// time, and neither the operator nor the target consented to that shape.
func checkTarget(t string) error {
	if strings.ContainsAny(t, "/,") {
		return fmt.Errorf("%w: target %q: CIDRs and lists are refused - scan one host at a time", refusedFlag, t)
	}
	if strings.Contains(t, "-") && net.ParseIP(strings.SplitN(t, "-", 2)[0]) != nil {
		return fmt.Errorf("%w: target %q: IP ranges are refused - scan one host at a time", refusedFlag, t)
	}
	if t == "" {
		return fmt.Errorf("%w: empty target", refusedFlag)
	}
	return nil
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return len(s) > 0
}

// parsePorts expands "80,100-103,443" into a sorted, deduped port list.
func parsePorts(spec string) ([]int, error) {
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			a, err1 := strconv.Atoi(strings.TrimSpace(lo))
			b, err2 := strconv.Atoi(strings.TrimSpace(hi))
			if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
				return nil, fmt.Errorf("%w: bad port range %q", refusedFlag, part)
			}
			if b-a+1 > 4096 {
				return nil, fmt.Errorf("%w: port range %q is too wide", refusedFlag, part)
			}
			for p := a; p <= b; p++ {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("%w: bad port %q", refusedFlag, part)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: empty port spec", refusedFlag)
	}
	sort.Ints(out)
	return out, nil
}

// Result of one host's scan.
type hostResult struct {
	target string
	ports  []PortResult
}

// DialProbe is the seam the tests swap: one TCP probe through the policy
// boundary, reporting open (true) or inconclusive (false). Production
// dials SOCKS5 through ALL_PROXY.
type DialProbe func(ctx context.Context, target string, port int) (open bool, err error)

// Run executes a parsed scan. proxyAddr is the worker-visible SOCKS5 URL
// (ALL_PROXY); an unusable proxy is a run-level failure - every port would
// be "inconclusive" for the same boring reason, and reporting that as a
// scan result would be noise.
func Run(ctx context.Context, o *Options, proxyAddr string) (*Result, error) {
	if o.Version {
		return &Result{
			Text:     "zerqon-nmap-shim 1.0 (an Nmap-compatible TCP connect front end; every scan routes through the task's egress proxy)\n",
			ExitCode: 0,
		}, nil
	}
	proxy, err := proxyHostPort(proxyAddr)
	if err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithTimeout(ctx, o.TotalTimeout)
	defer cancel()

	probe := func(ctx context.Context, target string, port int) (bool, error) {
		return socksProbe(ctx, proxy, target, port, o.ConnTimeout)
	}

	total := 0
	hosts := make([]hostResult, 0, len(o.Targets))
	open, inconcl := 0, 0
	truncated := false
	var proxyErrs, executed atomic.Int64
	for _, target := range o.Targets {
		results := make([]PortResult, len(o.Ports))
		sem := make(chan struct{}, o.InFlight)
		var done []chan struct{}
		for i, port := range o.Ports {
			if total >= o.MaxConnects || runCtx.Err() != nil {
				truncated = total >= o.MaxConnects
				break
			}
			total++
			sem <- struct{}{}
			d := make(chan struct{})
			done = append(done, d)
			go func(i, port int) {
				defer func() { <-sem; close(d) }()
				isOpen, perr := probe(runCtx, target, port)
				if perr != nil {
					// Transport failure TO the proxy, not a policy
					// refusal: the port has no result at all.
					proxyErrs.Add(1)
					return
				}
				executed.Add(1)
				results[i] = PortResult{Target: target, Port: port, Open: isOpen}
			}(i, port)
		}
		for _, d := range done {
			select {
			case <-d:
			case <-runCtx.Done():
			}
		}
		hr := hostResult{target: target, ports: results}
		for _, r := range hr.ports {
			if r.Port == 0 {
				continue // cut by the ceiling or the deadline
			}
			if r.Open {
				open++
			} else {
				inconcl++
			}
		}
		hosts = append(hosts, hr)
	}
	// A proxy that never answered means NOTHING was scanned through the
	// boundary - reporting a wall of "inconclusive" through a dead proxy
	// would be noise pretending to be a scan.
	if executed.Load() == 0 && proxyErrs.Load() > 0 {
		return nil, fmt.Errorf("nmap: the egress proxy is unreachable (%d connect attempts failed): nothing was scanned", proxyErrs.Load())
	}

	res := &Result{Open: open, Inconcl: inconcl}
	res.Text = renderText(o, hosts, truncated)
	res.XML = renderXML(o, hosts, truncated)
	if o.OutXML != "" {
		if werr := writeFile(o.OutXML, res.XML); werr != nil {
			return nil, fmt.Errorf("nmap: write %s: %w", o.OutXML, werr)
		}
	}
	res.ExitCode = 0
	return res, nil
}

// proxyHostPort normalizes ALL_PROXY ("socks5://name:8791") to a dialable
// host:port. Only the socks5 scheme makes sense here.
func proxyHostPort(proxyEnv string) (string, error) {
	s := strings.TrimSpace(proxyEnv)
	if s == "" {
		return "", errors.New("nmap: ALL_PROXY is not set - the worker has no route out and cannot scan (http tools still work)")
	}
	s = strings.TrimPrefix(s, "socks5://")
	s = strings.TrimPrefix(s, "socks5h://")
	if s == "" || strings.Contains(s, "://") {
		return "", fmt.Errorf("nmap: unsupported ALL_PROXY %q (want socks5://proxy:port)", proxyEnv)
	}
	if _, _, err := net.SplitHostPort(s); err != nil {
		return "", fmt.Errorf("nmap: bad ALL_PROXY %q: %v", proxyEnv, err)
	}
	return s, nil
}

// socksProbe is one SOCKS5 CONNECT through the proxy. The proxy resolves
// the name (the worker never resolves - its DNS has no outside path), pins
// the answer and enforces the never-list; every refusal collapses to
// (false, nil): inconclusive.
func socksProbe(ctx context.Context, proxy, target string, port int, timeout time.Duration) (bool, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", proxy)
	if err != nil {
		return false, err // proxy itself unreachable: run-level concern
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return false, nil
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil {
		return false, nil
	}
	req := []byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0}
	if ip := net.ParseIP(target); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			copy(req[4:8], v4)
		} else {
			req[3] = 4
			copy(req[4:20], ip.To16())
			req = append(req, 0, 0)
		}
	} else {
		req[3] = 3
		req = append(req[:4], byte(len(target)))
		req = append(req, target...)
		req = req[:4+1+len(target)]
		req = append(req, 0, 0)
	}
	binary.BigEndian.PutUint16(req[len(req)-2:], uint16(port))
	if _, err := conn.Write(req); err != nil {
		return false, nil
	}
	rep := make([]byte, 4)
	if _, err := io.ReadFull(conn, rep); err != nil {
		return false, nil
	}
	if rep[1] != 0 {
		return false, nil // refused by policy, by the target, or unreachable: inconclusive
	}
	// Connected: drain the variable-length bind address so the proxy's
	// copy loop sees a clean half-close, then report open.
	bnd := make([]byte, 256)
	switch rep[3] {
	case 1:
		_, _ = io.ReadFull(conn, bnd[:6])
	case 3:
		if _, err := io.ReadFull(conn, bnd[:1]); err == nil {
			_, _ = io.ReadFull(conn, bnd[:bnd[0]+2])
		}
	case 4:
		_, _ = io.ReadFull(conn, bnd[:18])
	}
	return true, nil
}

func renderText(o *Options, hosts []hostResult, truncated bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "zerqon-nmap-shim: TCP connect scan through the task's egress proxy (args: %s)\n", o.OriginalArgs)
	for _, h := range hosts {
		fmt.Fprintf(&b, "Host: %s\n", h.target)
		nOpen := 0
		for _, r := range h.ports {
			if r.Port == 0 {
				continue
			}
			if r.Open {
				nOpen++
			}
			if o.OpenOnly && !r.Open {
				continue
			}
			state := "inconclusive"
			if r.Open {
				state = "open"
			}
			fmt.Fprintf(&b, "  %d/tcp %s\n", r.Port, state)
		}
		if nOpen == 0 && !o.OpenOnly {
			b.WriteString("  (no ports proven open; every refusal is inconclusive, never evidence of closed)\n")
		}
	}
	if truncated {
		b.WriteString("TRUNCATED: the per-run connect ceiling was reached; raise -p precision, not the ceiling\n")
	}
	return b.String()
}

func renderXML(o *Options, hosts []hostResult, truncated bool) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?>` + "\n")
	fmt.Fprintf(&b, `<nmaprun scanner="zerqon-nmap-shim" args="%s">`+"\n", xmlEscape(o.OriginalArgs))
	for _, h := range hosts {
		addrtype := "dns"
		if ip := net.ParseIP(h.target); ip != nil {
			if ip.To4() != nil {
				addrtype = "ipv4"
			} else {
				addrtype = "ipv6"
			}
		}
		fmt.Fprintf(&b, "<host><address addr=\"%s\" addrtype=\"%s\"/><ports>\n", xmlEscape(h.target), addrtype)
		for _, r := range h.ports {
			if r.Port == 0 {
				continue
			}
			state := "inconclusive"
			if r.Open {
				state = "open"
			}
			if o.OpenOnly && state != "open" {
				continue
			}
			fmt.Fprintf(&b, "<port protocol=\"tcp\" portid=\"%d\"><state state=\"%s\"/></port>\n", r.Port, state)
		}
		b.WriteString("</ports></host>\n")
	}
	b.WriteString("<runstats><finished")
	if truncated {
		b.WriteString(` exit="truncated"`)
	}
	b.WriteString("/></runstats>\n</nmaprun>\n")
	return b.String()
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}

func writeFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o644)
}
