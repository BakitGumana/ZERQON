// zerqon-egress-proxy is the task network boundary service: an HTTP(S)
// proxy and a SOCKS5 server that only dial allowlisted hosts, pin DNS
// answers, and refuse never-list addresses (see internal/egress). The
// sandboxed worker gets HTTP(S)_PROXY and ALL_PROXY pointing here.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/egress"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8790", "HTTP(S) listen address")
	socks := flag.String("socks", "127.0.0.1:8791", "SOCKS5 listen address (empty = off)")
	allow := flag.String("allow", "", "comma-separated allowlist, e.g. example.com,*.api.example.test (empty = deny all)")
	deny := flag.String("deny", "", "comma-separated deny rules (host, *.suffix, IP, CIDR); beat the allowlist")
	never := flag.String("never", "", "comma-separated never CIDRs (docker subnets/gateways)")
	audit := flag.String("audit", "", "JSONL audit file (one line per decision); empty = no file")
	version := flag.Bool("version", false, "print the container wire version and exit")
	flag.Parse()
	if *version {
		// The manager's stale-image probe: a mismatch here rebuilds the
		// image before a campaign can fail on a missing flag.
		fmt.Println(egress.WireVersion)
		return
	}

	var allowlist []string
	if strings.TrimSpace(*allow) != "" {
		allowlist = strings.Split(*allow, ",")
	}
	// Explicit env beats the flags (the sidecar contract: the manager
	// passes the policy through env).
	if env := strings.TrimSpace(os.Getenv("ZERQON_EGRESS_ALLOW")); env != "" {
		allowlist = strings.Split(env, ",")
	}
	var auditFile *egress.Audit
	if strings.TrimSpace(*audit) != "" {
		a, err := egress.OpenAudit(*audit)
		if err != nil {
			log.Printf("egress proxy: audit file: %v (continuing without file audit)", err)
		} else {
			auditFile = a
		}
	}
	proxy := egress.NewProxy(allowlist)
	proxy.Audit = auditFile
	denyEntries := splitList(os.Getenv("ZERQON_EGRESS_DENY"), *deny)
	for _, c := range denyEntries {
		proxy.AddDenied(c)
	}
	// The never-seed from the manager: docker subnets and gateways join the
	// built-in never-list. A malformed entry fails the boundary - the
	// never-list must never silently drop a range somebody asked to deny.
	neverSpec := os.Getenv("ZERQON_NEVER_CIDRS")
	if strings.TrimSpace(neverSpec) == "" {
		neverSpec = *never // flag fallback when the manager passed nothing
	}
	neverEntries, err := egress.NeverCIDRsFromEnv(neverSpec)
	if err != nil {
		log.Printf("egress proxy: %v", err)
		os.Exit(1)
	}
	if len(neverEntries) > 0 {
		nl, err := egress.NewNeverList(neverEntries)
		if err != nil {
			log.Printf("egress proxy: %v", err)
			os.Exit(1)
		}
		proxy.Never = nl
	}
	fmt.Printf("zerqon-egress-proxy: %s socks %s (allowlist: %d entries, empty = deny all; never entries: %d builtin+extra; deny rules: %d)\n",
		*addr, *socks, len(allowlist), 16+len(neverEntries), len(denyEntries))
	errCh := make(chan error, 2)
	srv := &http.Server{Addr: *addr, Handler: proxy}
	go func() { errCh <- srv.ListenAndServe() }()
	if strings.TrimSpace(*socks) != "" {
		go func() { errCh <- proxy.ListenAndServeSOCKS5(*socks) }()
	}
	if err := <-errCh; err != nil {
		log.Printf("egress proxy: %v", err)
		os.Exit(1)
	}
}

// splitList prefers the env value, falling back to the flag.
func splitList(env, flagVal string) []string {
	v := strings.TrimSpace(env)
	if v == "" {
		v = strings.TrimSpace(flagVal)
	}
	if v == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
