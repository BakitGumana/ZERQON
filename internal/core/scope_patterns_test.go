package core

// C9 workspace-scope tests: glob allow/deny patterns (deny wins), the
// subdomains toggle, and the enforced/opt-in contract.

import "testing"

func TestScopePatternsDenyWins(t *testing.T) {
	s, err := NewScopeFromPatterns(
		[]string{"acme.com", "*.acme.com"},
		[]string{"/logout", "/delete/*", "evil.com"},
		false, true)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"https://acme.com/":             true,
		"https://api.acme.com/v1":       true, // *.acme.com covers subdomains AND the bare domain
		"https://acme.com/api/users":    true,
		"https://acme.com/logout":       false, // deny
		"https://api.acme.com/delete/9": false, // deny glob crosses "/"
		"https://evil.com/":             false, // host deny
		"https://other.com/":            false, // not in scope
	}
	for u, want := range cases {
		if got := s.InScope(u); got != want {
			t.Errorf("InScope(%q) = %v, want %v", u, got, want)
		}
	}
}

func TestScopePatternsSubdomainsToggle(t *testing.T) {
	// without the toggle, a plain host entry covers only itself
	s, _ := NewScopeFromPatterns([]string{"acme.com"}, nil, false, true)
	if !s.InScope("https://acme.com/") {
		t.Error("plain host must be in scope")
	}
	if s.InScope("https://api.acme.com/") {
		t.Error("subdomain must be out of scope when the toggle is off")
	}
	// with it, subdomains ride along
	s2, _ := NewScopeFromPatterns([]string{"acme.com"}, nil, true, true)
	if !s2.InScope("https://api.acme.com/") {
		t.Error("subdomain must be in scope when the toggle is on")
	}
}

func TestScopePatternsDenyOnly(t *testing.T) {
	// no allow entries: everything is allowed minus denies - even the
	// seed-host concept is absent from a pattern scope
	s, err := NewScopeFromPatterns(nil, []string{"/billing/charge"}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if !s.InScope("https://anywhere.test/page") {
		t.Error("deny-only scope allows every other host")
	}
	if s.InScope("https://anywhere.test/billing/charge") {
		t.Error("denied path must refuse")
	}
}

func TestScopePatternsInertWhenUnenforced(t *testing.T) {
	s, _ := NewScopeFromPatterns([]string{"acme.com"}, []string{"evil.com"}, false, false)
	for _, u := range []string{"https://evil.com/", "https://acme.com/", "http://169.254.169.254/"} {
		if !s.InScope(u) {
			t.Errorf("unenforced scope must allow %s", u)
		}
	}
	if s.Enforced() {
		t.Error("Enforced() must reflect the construction flag")
	}
}

func TestScopeEnforcedAccessor(t *testing.T) {
	enf, _ := NewScope("https://x.test", false, true)
	free, _ := NewScope("https://x.test", false, false)
	if !enf.Enforced() || free.Enforced() {
		t.Fatal("Enforced() accessor wrong")
	}
	var nilScope *Scope
	if nilScope.Enforced() {
		t.Error("nil scope must read unenforced")
	}
}
