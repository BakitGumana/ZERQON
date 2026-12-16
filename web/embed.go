// Package webembed carries the built console UI into the binary, so the
// release artifact runs with no checkout and no side files: the launcher
// falls back to this embedded UI when no web/dist directory exists on disk.
//
// The embed always compiles: web/dist/.gitkeep is committed, and the release
// build (or a local `npm --prefix web run build`) replaces the placeholder
// with the real UI before `go build`.
package webembed

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// UI returns the built console rooted at dist/, ready for http.FS. ok is
// false when the placeholder tree is all there is (no index.html), which
// the server reports honestly instead of serving a broken page.
func UI() (fs.FS, bool) {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		return nil, false
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return nil, false
	}
	return sub, true
}

// IndexHTML returns the built console's index.html (for tests that need
// the real bundle's hashed asset names).
func IndexHTML() ([]byte, bool) {
	data, err := dist.ReadFile("dist/index.html")
	if err != nil {
		return nil, false
	}
	return data, true
}
