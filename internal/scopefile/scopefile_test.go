package scopefile

// P5 tests: the scope artifact signs, tampering breaks the signature, the
// window gates by day and clock, and the allowlist seed is exactly the
// named scope (derived hosts never ride along).

import (
	"strings"
	"testing"
	"time"
)

func signedScope(t *testing.T, key []byte) *ScopeFile {
	t.Helper()
	s := &ScopeFile{
		Version: Version, Target: "https://app.example.com",
		Hosts:   []string{"api.example.com", "app.example.com"},
		Methods: []string{"GET", "POST"},
		RateRPM: 120,
		Window:  &Window{Days: []string{"Mon", "Tue", "Wed", "Thu", "Fri"}, Start: "09:00", End: "18:00"},
		Notes:   "engagement 42, standard rules of engagement",
	}
	s.Sign(key)
	return s
}

func TestSignAndVerifyRoundTrip(t *testing.T) {
	key := []byte("engagement-42-key")
	s := signedScope(t, key)
	if !s.Verify(key) {
		t.Fatal("the signed scope must verify with the same key")
	}
	if s.Verify([]byte("wrong key")) {
		t.Fatal("the signed scope must not verify with another key")
	}
	// Tampering with any covered field breaks the signature.
	tampered := *s
	tampered.RateRPM = 9999
	if tampered.Verify(key) {
		t.Fatal("a tampered rate ceiling must not verify")
	}
	tampered = *s
	tampered.Hosts = append(tampered.Hosts, "internal-db.corp.local")
	if tampered.Verify(key) {
		t.Fatal("an added host must not verify")
	}
	// An unsigned scope never verifies.
	unsigned := *s
	unsigned.Signature = ""
	if unsigned.Verify(key) {
		t.Fatal("an unsigned scope must not verify")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	key := []byte("engagement-42-key")
	s := signedScope(t, key)
	path := t.TempDir() + "/scope.json"
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Verify(key) {
		t.Fatal("the loaded scope must verify")
	}
	if loaded.Target != s.Target || len(loaded.Hosts) != 2 {
		t.Fatalf("round trip lost fields: %+v", loaded)
	}
}

func TestInWindowGatesByDayAndClock(t *testing.T) {
	s := signedScope(t, []byte("k"))
	// 2026-12-31 is a Thursday, 14:00 UTC - inside the window.
	in := time.Date(2026, 12, 31, 14, 0, 0, 0, time.UTC)
	if !s.InWindow(in) {
		t.Fatal("Thursday 14:00 must be in the business-hours window")
	}
	// Saturday: out.
	if s.InWindow(time.Date(2027, 1, 2, 14, 0, 0, 0, time.UTC)) {
		t.Fatal("Saturday must be out of the window")
	}
	// Thursday 03:00: out.
	if s.InWindow(time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC)) {
		t.Fatal("03:00 must be out of the 09:00-18:00 window")
	}
	// No window: always in.
	s.Window = nil
	if !s.InWindow(time.Date(2027, 1, 2, 3, 0, 0, 0, time.UTC)) {
		t.Fatal("a scope without a window is always in-window")
	}
}

func TestAllowlistSeedIsExactlyTheNamedScope(t *testing.T) {
	s := signedScope(t, []byte("k"))
	seed := s.AllowlistSeed()
	joined := strings.Join(seed, ",")
	if !strings.Contains(joined, "app.example.com") || !strings.Contains(joined, "api.example.com") {
		t.Fatalf("the seed must carry the named hosts: %v", seed)
	}
	if strings.Contains(joined, "https://") || strings.Contains(joined, "/") {
		t.Fatalf("the seed must be bare hosts: %v", seed)
	}
	if len(seed) != 2 {
		t.Fatalf("the target dedupes against the hosts list: %v", seed)
	}
}
