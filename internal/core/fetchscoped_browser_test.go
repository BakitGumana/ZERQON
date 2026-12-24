package core

// The v1-scan blind-spot regression: Vercel walls EVERY path (HTML and
// static bundles alike) and binds its clearance to the answering client's
// TLS fingerprint, so a solved cookie cannot carry the scan's HTTP client
// through. FetchScoped must render challenged in-scope pages through the
// wired browser - and must NOT render third-party hosts the challenge page
// links to.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const challengeBody = `<html><body>Vercel Security Checkpoint</body></html>`
const appBody = `<html><head><script src="/config.js"></script></head><body><div id="__next">Welcome back</div></body></html>`

// stubDoer always answers with the wall (what Vercel does to plain clients).
type stubDoer struct{}

func (stubDoer) Get(ctx context.Context, rawURL string, headers map[string]string) (*Probe, error) {
	h := http.Header{}
	h.Set("X-Vercel-Mitigated", "challenge")
	h.Set("Content-Type", "text/html")
	return &Probe{Status: 403, Headers: h, Body: challengeBody}, nil
}

func (stubDoer) Do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (*Probe, error) {
	return stubDoer{}.Get(ctx, rawURL, headers)
}

// stubRenderer counts calls and answers with the rendered app.
type stubRenderer struct {
	calls int
	fail  bool
}

func (r *stubRenderer) RenderPage(ctx context.Context, rawURL string) (int, string, []byte, error) {
	r.calls++
	if r.fail {
		return 0, "", nil, fmt.Errorf("render failed")
	}
	return 200, "text/html", []byte(appBody), nil
}

func testModuleContext(t *testing.T, target string, r BrowserRenderer) *ModuleContext {
	t.Helper()
	settings := DefaultSettings()
	settings.Target = target
	settings.Mode = ModeSafe
	scope, err := NewScope(target, false, false)
	if err != nil {
		t.Fatal(err)
	}
	return &ModuleContext{
		Settings: &settings, Scope: scope, Shared: NewScanShared(),
		Client: stubDoer{}, Module: "test", Browser: r,
	}
}

func TestFetchScopedRendersChallengedPage(t *testing.T) {
	target := "https://linkguard-ph.vercel.app"
	r := &stubRenderer{}
	mc := testModuleContext(t, target, r)

	probe, err := mc.FetchScoped(context.Background(), target+"/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	if r.calls != 1 {
		t.Fatalf("renderer calls = %d, want 1", r.calls)
	}
	if probe.Status != 200 || !strings.Contains(probe.Body, `id="__next"`) {
		t.Fatalf("probe = %d/%.80s, want the rendered app", probe.Status, probe.Body)
	}
	if DetectChallenge(probe.Status, probe.Headers, []byte(probe.Body)) != "" {
		t.Fatal("rendered response still reads as a challenge")
	}
}

func TestFetchScopedKeepsWallWhenRenderFails(t *testing.T) {
	target := "https://linkguard-ph.vercel.app"
	r := &stubRenderer{fail: true}
	mc := testModuleContext(t, target, r)

	probe, err := mc.FetchScoped(context.Background(), target+"/")
	if err != nil {
		t.Fatal(err)
	}
	if probe.Status != 403 {
		t.Fatalf("status %d, want the honest 403 wall", probe.Status)
	}
	if !strings.Contains(probe.Body, "Security Checkpoint") {
		t.Fatalf("body should be the wall, got %.80s", probe.Body)
	}
}

func TestFetchScopedNeverRendersThirdParty(t *testing.T) {
	target := "https://linkguard-ph.vercel.app"
	r := &stubRenderer{}
	mc := testModuleContext(t, target, r)

	// a foreign asset the challenge page links to: in scope (unenforced),
	// but the wall is not ours to solve
	probe, err := mc.FetchScoped(context.Background(), "https://dka575ofm4ao0.cloudfront.net/packs/x.js")
	if err != nil {
		t.Fatal(err)
	}
	if r.calls != 0 {
		t.Fatalf("renderer called %d times for a third-party host", r.calls)
	}
	if probe.Status != 403 {
		t.Fatalf("status %d, want the untouched 403", probe.Status)
	}
}

func TestFetchScopedNoBrowserKeepsWall(t *testing.T) {
	target := "https://linkguard-ph.vercel.app"
	mc := testModuleContext(t, target, nil)

	probe, err := mc.FetchScoped(context.Background(), target+"/")
	if err != nil {
		t.Fatal(err)
	}
	if probe.Status != 403 {
		t.Fatalf("status %d, want the honest 403 wall", probe.Status)
	}
}
