package detection

import (
	"strings"
	"testing"
)

func TestNormalizeStripsVolatileContent(t *testing.T) {
	a := `{"csrf_token": "aB3dEf9kLm2nOpQr", "ts": "2026-11-10 14:22:31", "id": 48151623, "user": "admin"}`
	b := `{"csrf_token": "Zz9Yy8Xx7Ww6Vv5Uu", "ts": "2026-01-02 03:04:05", "id": 99999999, "user": "admin"}`
	na, nb := Normalize(a), Normalize(b)
	if na != nb {
		t.Errorf("volatile content not normalized:\n  a=%q\n  b=%q", na, nb)
	}
	if !strings.Contains(na, "admin") {
		t.Errorf("stable content must survive normalization: %q", na)
	}
}

func TestNormalizeStripsHexTokens(t *testing.T) {
	a := "etag: deadbeefdeadbeefdeadbeef status=ok"
	b := "etag: 0123abcdef0123abcdef123456 status=ok"
	if Normalize(a) != Normalize(b) {
		t.Error("hex tokens should normalize away")
	}
}

func TestSimilarity(t *testing.T) {
	if got := Similarity("identical", "identical"); got != 1 {
		t.Errorf("identical strings: %v", got)
	}
	if got := Similarity("", "something"); got != 0 {
		t.Errorf("empty vs non-empty: %v", got)
	}
	same := Similarity(
		"<h1>Welcome</h1><p>Home page content</p>",
		"<h1>Welcome</h1><p>Home page content</p>",
	)
	if same < 0.99 {
		t.Errorf("same page: %v", same)
	}
	different := Similarity(
		"<h1>Sign in</h1><form><input name=user></form><p>Invalid credentials</p>",
		"<h1>Sign in</h1><form><input name=user></form><p>Invalid credentials</p><b>Warning: mysqli syntax error OR 1=1</b>",
	)
	if different > 0.95 {
		t.Errorf("payload with SQL error must differ enough from baseline, got %v", different)
	}
}

func TestUnifiedDiffMarksChanges(t *testing.T) {
	d := UnifiedDiff("line one\nline two\nold value\n", "line one\nline two\nnew value\n")
	if !strings.Contains(d, "+") || !strings.Contains(d, "-") {
		t.Errorf("diff must mark changes: %q", d)
	}
}
