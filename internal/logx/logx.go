// Package logx keeps console output (and Go runtime panic traces) on disk so
// a crash is always diagnosable, even when the console window closes with it.
package logx

import (
	"io"
	"log"
	"os"
	"path/filepath"
)

// maxLogSize rotates the log before a run when it exceeds this (5 MB):
// an append-forever log grows without bound on long-lived installs.
const maxLogSize = 5 * 1024 * 1024

// DefaultLogPath returns <user config dir>/roastmywebsite/rmw.log.
func DefaultLogPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "roastmywebsite", "rmw.log")
}

// rotate keeps one generation (rmw.log.1): when the log exceeds
// maxLogSize it is shifted aside and the previous generation is dropped.
func rotate(path string) {
	if st, err := os.Stat(path); err == nil && st.Size() > maxLogSize {
		old := path + ".1"
		_ = os.Remove(old)
		_ = os.Rename(path, old)
	}
}

// TeeStderr redirects process stderr (fd 2) to the log file while console
// output continues: normal log writes still reach the console via
// log.SetOutput, and runtime panic traces - which bypass os.Stderr and write
// to fd 2 directly - land in the file instead of vanishing with the window.
// The file is created 0600 (audit P3: log lines carry URLs and scan
// metadata; they are local-only) and rotated before each launch.
func TeeStderr(path string) error {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	rotate(path)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	console := os.Stderr
	if err := redirectStderr(f); err != nil {
		return err
	}
	log.SetOutput(io.MultiWriter(console, f))
	log.SetFlags(log.Ldate | log.Ltime)
	return nil
}
