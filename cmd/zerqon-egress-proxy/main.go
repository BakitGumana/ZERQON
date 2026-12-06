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
	flag.Parse()

	var allowlist []string
	if strings.TrimSpace(*allow) != "" {
		allowlist = strings.Split(*allow, ",")
	}
	proxy := egress.NewProxy(allowlist)
	fmt.Printf("zerqon-egress-proxy: %s (allowlist: %d entries, empty = deny all)\n", *addr, len(allowlist))
	srv := &http.Server{Addr: *addr, Handler: proxy}
	if err := srv.ListenAndServe(); err != nil {
		log.Printf("egress proxy: %v", err)
		os.Exit(1)
	}
}
