//go:build windows

package logx

import (
	"os"

	"golang.org/x/sys/windows"
)

// redirectStderr points the OS-level stderr handle at f. Verified to capture
// Go runtime panic traces (they write to fd 2 directly, not os.Stderr).
func redirectStderr(f *os.File) error {
	return windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(f.Fd()))
}
