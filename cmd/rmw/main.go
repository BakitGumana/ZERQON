// Command rmw is the v2 Go implementation of Roast My Website.
//
// Build: go build -o dist/rmw ./cmd/rmw        (Linux)
//        go build -o dist/rmw.exe ./cmd/rmw    (Windows — -o uses the
//        path verbatim: without .exe you get an extensionless file and
//        the real exe keeps running stale code)
//
// On Windows, double-clicking the exe (no arguments, launched from
// Explorer) starts the web console interactively instead of showing the
// "open cmd.exe" hint — see internal/web.LaunchInteractive.
package main

import (
	"os"

	"github.com/inconshreveable/mousetrap"

	"github.com/IloveSinigang666/roastmywebsite/internal/cli"
	"github.com/IloveSinigang666/roastmywebsite/internal/logx"
	"github.com/IloveSinigang666/roastmywebsite/internal/web"
)

func main() {
	// Crash evidence must survive the console window: tee stderr (including
	// runtime panic traces) to a log file before anything else runs.
	if err := logx.TeeStderr(logx.DefaultLogPath()); err != nil {
		println("log tee unavailable:", err.Error())
	}
	// Double-click mode: Explorer parent + no arguments → console launcher.
	if len(os.Args) == 1 && mousetrap.StartedByExplorer() {
		if err := web.LaunchInteractive(); err != nil {
			os.Exit(1)
		}
		return
	}
	cli.Execute()
}
