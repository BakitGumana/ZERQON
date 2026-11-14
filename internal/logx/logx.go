// Package logx keeps console output (and Go runtime panic traces) on disk so
// a crash is always diagnosable, even when the console window closes with it.
package logx

import (
	"io"
	"log"
	"os"
	"path/filepath"
)

// DefaultLogPath returns <user config dir>/roastmywebsite/rmw.log.
func DefaultLogPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "roastmywebsite", "rmw.log")
}

// TeeStderr redirects process stderr (fd 2) to the log file while console
// output continues: normal log writes still reach the console via
// log.SetOutput, and runtime panic traces - which bypass os.Stderr and write
// to fd 2 directly - land in the file instead of vanishing with the window.
func TeeStderr(path string) error {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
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
