// zerqon-nmap-shim is what /usr/local/bin/nmap is inside the worker image:
// a TCP connect-scan front end whose every dial rides the task's egress
// proxy (ALL_PROXY). Raw-packet modes are refused, refused ports report
// inconclusive, and the connect ceiling keeps a scan from becoming a flood.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/IloveSinigang666/zerqon/internal/nmapshim"
)

func main() {
	o, err := nmapshim.ParseArgv(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "nmap: "+err.Error())
		os.Exit(2) // usage refusal: the model must see why nothing ran
	}
	res, err := nmapshim.Run(context.Background(), o, os.Getenv("ALL_PROXY"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "nmap: "+err.Error())
		os.Exit(1) // unusable proxy: nothing was scanned, say so
	}
	fmt.Print(res.Text)
	if res.Inconcl > 0 && res.Open == 0 {
		fmt.Fprintln(os.Stderr, "nmap: no ports proven open (refusals are inconclusive, never evidence of closed)")
	}
	os.Exit(res.ExitCode)
}
