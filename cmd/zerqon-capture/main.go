// zerqon-capture: the operator's ad-hoc capture station (governance D5).
//
// Runs TWO listeners that share one recording proxy and one in-memory store:
//
//	--http 127.0.0.1:8788   the recording MITM proxy (point HTTP(S)_PROXY at it)
//	--socks 127.0.0.1:1080  a SOCKS5 front-end (point --socks5-host-dns at it;
//	                        loopback clients only, CONNECT only)
//
// The CA is generated under --ca-dir (install root.crt to capture TLS).
// Captures are dumped to --out as a HAR every --dump-seconds and on
// Ctrl-C, so the session survives: import the HAR into the console with
// POST /api/traffic/import.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

func main() {
	httpAddr := flag.String("http", "127.0.0.1:8788", "recording proxy listen address")
	socksAddr := flag.String("socks", "127.0.0.1:1080", "SOCKS5 front-end listen address")
	caDir := flag.String("ca-dir", "data/capture-ca", "CA key/cert directory (created on first run)")
	out := flag.String("out", "capture.har", "HAR dump path (written periodically and on shutdown)")
	dumpSecs := flag.Int("dump-seconds", 60, "HAR dump interval")
	taskID := flag.String("task", "", "attribute captures to a task id (optional)")
	flag.Parse()

	ca, err := traffic.LoadOrGenerate(*caDir)
	if err != nil {
		log.Fatalf("capture: CA: %v", err)
	}
	fmt.Printf("zerqon-capture: CA at %s (install the root cert into your trust store to capture TLS)\n", *caDir)

	store := traffic.NewMemoryStore()
	recorder := &traffic.Proxy{CA: ca, Store: store, TaskID: *taskID}

	// Recording proxy (HTTP).
	httpLn, err := net.Listen("tcp", *httpAddr)
	if err != nil {
		log.Fatalf("capture: http listen: %v", err)
	}
	go func() { _ = (&http.Server{Handler: recorder}).Serve(httpLn) }()
	fmt.Printf("zerqon-capture: recording proxy on http://%s\n", *httpAddr)

	// SOCKS5 front-end → the recorder.
	socksLn, err := net.Listen("tcp", *socksAddr)
	if err != nil {
		log.Fatalf("capture: socks listen: %v", err)
	}
	fe := &traffic.SOCKS5Frontend{Recorder: httpLn.Addr().String(), LoopbackOnly: true}
	go func() { _ = fe.Serve(socksLn) }()
	fmt.Printf("zerqon-capture: socks5 on %s (loopback clients only, CONNECT only)\n", *socksAddr)

	dump := func(why string) {
		doc, err := traffic.HAR(context.Background(), store, *taskID, 100000)
		if err != nil {
			log.Printf("capture: HAR: %v", err)
			return
		}
		if err := os.WriteFile(*out, doc, 0o600); err != nil {
			log.Printf("capture: write %s: %v", *out, err)
			return
		}
		fmt.Printf("zerqon-capture: %s → %s\n", why, *out)
	}

	ticker := time.NewTicker(time.Duration(*dumpSecs) * time.Second)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	for {
		select {
		case <-ticker.C:
			dump("periodic dump")
		case <-sig:
			dump("shutdown dump")
			return
		}
	}
}
