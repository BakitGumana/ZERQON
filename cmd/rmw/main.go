// Command rmw is the v2 Go implementation of Roast My Website.
//
// Build: go build -o dist/rmw ./cmd/rmw
//
// On Windows, double-clicking the exe (no arguments, launched from
// Explorer) starts the web console interactively instead of showing the
// "open cmd.exe" hint — see internal/web.LaunchInteractive.
package main

import (
	"os"

	"github.com/inconshreveable/mousetrap"

	"github.com/IloveSinigang666/roastmywebsite/internal/cli"
	"github.com/IloveSinigang666/roastmywebsite/internal/web"
)

func main() {
	// Double-click mode: Explorer parent + no arguments → console launcher.
	if len(os.Args) == 1 && mousetrap.StartedByExplorer() {
		if err := web.LaunchInteractive(); err != nil {
			os.Exit(1)
		}
		return
	}
	cli.Execute()
}
