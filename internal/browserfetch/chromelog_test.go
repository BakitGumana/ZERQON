package browserfetch

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

// chromeLog is the concurrency-safe sink that captures the browser process's
// stdout/stderr so a failed launch surfaces its cause. chromedp copies process
// output into it from a goroutine while the main goroutine may read it, so both
// operations must be safe under the race detector.

func TestChromeLogCapturesAndTails(t *testing.T) {
	var c chromeLog
	if got := c.tail(); got != "" {
		t.Fatalf("empty log tail = %q, want empty", got)
	}
	fmt.Fprint(&c, "  chrome failed to start: cannot open display\n")
	got := c.tail()
	if got != "chrome failed to start: cannot open display" {
		t.Fatalf("tail = %q, want trimmed single line", got)
	}
}

func TestChromeLogTailIsLengthBounded(t *testing.T) {
	var c chromeLog
	// Write well past the 2000-char tail bound.
	c.Write([]byte(strings.Repeat("A", 1000)))
	c.Write([]byte(strings.Repeat("B", 4000)))
	got := c.tail()
	if len(got) != 2000 {
		t.Fatalf("tail length = %d, want 2000", len(got))
	}
	// tail keeps the MOST RECENT output - the end, where Chrome's final
	// (usually fatal) line lands.
	if strings.Contains(got, "A") {
		t.Fatalf("tail retained oldest bytes; want only the most recent")
	}
	if got != strings.Repeat("B", 2000) {
		t.Fatalf("tail is not the trailing 2000 bytes")
	}
}

func TestChromeLogWriteIsSoftCapped(t *testing.T) {
	var c chromeLog
	// Drive the retained buffer past the 64 KiB soft cap; Write must keep
	// accepting (and reporting full length) so chromedp's copy never blocks
	// or errors, even though the excess is dropped.
	chunk := []byte(strings.Repeat("x", 4096))
	for i := 0; i < 40; i++ { // 160 KiB offered, cap is 64 KiB
		n, err := c.Write(chunk)
		if err != nil {
			t.Fatalf("Write returned err: %v", err)
		}
		if n != len(chunk) {
			t.Fatalf("Write reported n=%d, want %d (len must reflect the offer)", n, len(chunk))
		}
	}
}

func TestChromeLogReset(t *testing.T) {
	var c chromeLog
	c.Write([]byte("stale boot noise"))
	c.reset()
	if got := c.tail(); got != "" {
		t.Fatalf("after reset, tail = %q, want empty", got)
	}
}

func TestChromeLogConcurrentWritesAndReads(t *testing.T) {
	var c chromeLog
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				c.Write([]byte("line\n"))
				_ = c.tail()
			}
		}()
	}
	wg.Wait()
	if c.tail() == "" {
		t.Fatalf("expected captured output after concurrent writes")
	}
}
