// zerqon-egress-proxy is the task network boundary service: an HTTP(S)
// proxy that only dials allowlisted hosts and pins DNS answers (see
// internal/egress). The sandboxed worker gets HTTP(S)_PROXY pointing here.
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
	addr := flag.String("addr", "127.0.0.1:8790", "listen address")
	allow := flag.String("allow", "", "comma-separated allowlist, e.g. example.com,*.api.example.test (empty = deny all)")
	audit := flag.String("audit", "", "JSONL audit file (one line per decision); empty = no file")
	flag.Parse()

	var allowlist []string
	if strings.TrimSpace(*allow) != "" {
		allowlist = strings.Split(*allow, ",")
	}
	// An explicit ZERQON_EGRESS_ALLOW env beats the flag (the sidecar
	// contract: the manager passes the allowlist through env).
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
	fmt.Printf("zerqon-egress-proxy: %s (allowlist: %d entries, empty = deny all)\n", *addr, len(allowlist))
	srv := &http.Server{Addr: *addr, Handler: proxy}
	if err := srv.ListenAndServe(); err != nil {
		log.Printf("egress proxy: %v", err)
		os.Exit(1)
	}
}
