// Command rmw is the v2 Go implementation of ZERQON.
//
// Build: go build -o dist/rmw ./cmd/rmw        (Linux)
//
//	go build -o dist/zerqon.exe ./cmd/rmw    (Windows - -o uses the
//	path verbatim: without .exe you get an extensionless file and
//	the real exe keeps running stale code)
//
// On Windows, double-clicking the exe (no arguments, launched from
// Explorer) starts the web console interactively instead of showing the
// "open cmd.exe" hint - see internal/web.LaunchInteractive.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/inconshreveable/mousetrap"

	"github.com/IloveSinigang666/zerqon/internal/cli"
	"github.com/IloveSinigang666/zerqon/internal/logx"
	"github.com/IloveSinigang666/zerqon/internal/web"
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
			launchFailure(err)
		}
		return
	}
	cli.Execute()
}

// launchFailure keeps a double-click startup failure on screen. The
// Explorer-spawned console window dies with the process, so a bare os.Exit(1)
// looks like "it opens then closes fast" with no error anywhere. The message
// goes to stdout (stderr is teed to the log file) and the process waits for
// Enter before exiting.
func launchFailure(err error) {
	_, _ = fmt.Fprintf(os.Stdout, "\nZERQON could not start:\n  %v\n", err)
	if strings.Contains(err.Error(), "postgres") {
		_, _ = fmt.Fprintln(os.Stdout, `
PostgreSQL is the default system of record. Either:
  - start PostgreSQL, e.g. Docker Desktop plus:
      docker run -d --name zerqon-pg -e POSTGRES_USER=zerqon -e POSTGRES_PASSWORD=zerqon -e POSTGRES_DB=zerqon -p 5432:5432 postgres:16
    (the schema is applied automatically on first start), or
  - set ZERQON_DB=sqlite to run on the local dev database:
      set ZERQON_DB=sqlite  (cmd)   /   $env:ZERQON_DB="sqlite"  (PowerShell)`)
	}
	_, _ = fmt.Fprintln(os.Stdout, "\nDetails are also in %AppData%\\zerqon\\zerqon.log - press Enter to close…")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	os.Exit(1)
}
