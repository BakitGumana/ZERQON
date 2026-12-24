package core

import (
	"testing"
)

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"https://example.com/path":  "example.com",
		"example.com":               "example.com",
		"HTTP://EXAMPLE.COM:8080/x": "example.com",
		"http://sub.example.com":    "sub.example.com",
	}
	for in, want := range cases {
		got, err := NormalizeHost(in)
		if err != nil {
			t.Fatalf("NormalizeHost(%q): %v", in, err)
		}
		if got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
	if _, err := NormalizeHost(""); err == nil {
		t.Error("expected error for empty target")
	}
}

func TestScopeInScope(t *testing.T) {
	s, err := NewScope("https://example.com", true, true)
	if err != nil {
		t.Fatal(err)
	}
	if !s.InScope("https://example.com/a") {
		t.Error("seed host should be in scope")
	}
	if !s.InScope("http://api.example.com") {
		t.Error("subdomain should be in scope when allowed")
	}
	if s.InScope("https://evil.com") {
		t.Error("unrelated host must be out of scope")
	}

	strict, _ := NewScope("example.com", false, true)
	if strict.InScope("https://api.example.com") {
		t.Error("subdomain must be out of scope when not allowed")
	}
}

func TestScopeUnenforcedAllowsEverything(t *testing.T) {
	// the default: confinement is opt-in - an unenforced scope allows
	// every host and the allowlist is inert
	free, err := NewScope("https://example.com", true, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{
		"https://example.com/a",
		"https://sub.example.com/x",
		"https://evil.com/steal",
		"http://169.254.169.254/latest/meta-data",
	} {
		if !free.InScope(u) {
			t.Errorf("unenforced scope must allow %s", u)
		}
	}
}

func TestScanSettingsValid(t *testing.T) {
	s := DefaultSettings()
	if err := s.Valid(); err == nil {
		t.Error("expected ErrNoTarget without target")
	}
	s.Target = "example.com"
	if err := s.Valid(); err != nil {
		t.Errorf("valid settings rejected: %v", err)
	}
	s.Rate = -1
	if err := s.Valid(); err == nil {
		t.Error("negative rate must be rejected")
	}
}
