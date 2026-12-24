// zerqon-runner is the sandbox runner service (plan section 7): it owns a
// Backend and exposes POST /v1/exec {spec} -> {stdout, stderr, exit}. The
// panel never runs agent commands itself - it calls this API, whose worker
// containers are disposable and non-root.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/sandbox"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8791", "listen address")
	token := flag.String("token", os.Getenv("ZERQON_RUNNER_TOKEN"), "shared token (required)")
	mode := flag.String("backend", "docker", "docker | off")
	image := flag.String("image", os.Getenv("ZERQON_WORKER_IMAGE"), "worker image (default: zerqon-worker:dev)")
	flag.Parse()

	if strings.TrimSpace(*token) == "" {
		fmt.Fprintln(os.Stderr, "zerqon-runner: a shared token is required (ZERQON_RUNNER_TOKEN or --token)")
		os.Exit(2)
	}

	var backend sandbox.Backend
	switch strings.ToLower(*mode) {
	case "docker":
		backend = &sandbox.Docker{DefaultImage: *image}
	case "off":
		b, err := sandbox.NewOff()
		if err != nil {
			fmt.Fprintln(os.Stderr, "zerqon-runner:", err)
			os.Exit(2)
		}
		backend = b
	default:
		fmt.Fprintf(os.Stderr, "zerqon-runner: unknown backend %q\n", *mode)
		os.Exit(2)
	}

	mux := http.NewServeMux()
	mux.Handle("/v1/", sandbox.ServeExec(backend, *token))
	fmt.Printf("zerqon-runner: %s backend=%s image=%s\n", *addr, backend.Name(), *image)
	if err := (&http.Server{Addr: *addr, Handler: mux}).ListenAndServe(); err != nil {
		log.Printf("runner: %v", err)
		os.Exit(1)
	}
}
