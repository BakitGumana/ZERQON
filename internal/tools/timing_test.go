package tools

import "testing"

// Rendered durations of any width leave the same content size.
func TestTimingBytesCoverEveryRenderedDuration(t *testing.T) {
	for _, pair := range [][2]string{
		{"[timing: total 9ms]", "[timing: total 1234ms]"},
		{"a status=200 bytes=5 ms=9 hash=ab", "a status=200 bytes=5 ms=1234 hash=ab"},
		{"baseline    9ms (status 200)", "baseline 12345ms (status 200)"},
	} {
		a, b := len(pair[0])-timingBytes(pair[0]), len(pair[1])-timingBytes(pair[1])
		if a != b {
			t.Errorf("%q and %q count %d and %d bytes", pair[0], pair[1], a, b)
		}
	}
	if n := timingBytes("status=200 bytes=512"); n != 0 {
		t.Errorf("text without durations counted %d", n)
	}
}
