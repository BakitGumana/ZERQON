//go:build !windows

package logx

import "os"

// redirectStderr is a no-op off Windows; panics keep going to stderr.
func redirectStderr(f *os.File) error { return nil }
