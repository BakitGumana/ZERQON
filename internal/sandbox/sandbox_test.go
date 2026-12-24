package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// echoArgv runs `echo s` portably (echo is a shell builtin on Windows).
func echoArgv(s string) []string {
	if runtime.GOOS == "windows" {
		return []string{"cmd", "/c", "echo", s}
	}
	return []string{"echo", s}
}

func TestValidateSpecSafetyRails(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Spec)
		wantErr bool
	}{
		{"empty argv", func(s *Spec) { s.Argv = nil }, true},
		{"no image", func(s *Spec) { s.Image = "" }, true},
		{"allowlist without proxy", func(s *Spec) { s.Net = NetAllowlist; s.ProxyAddr = "" }, true},
		{"30m+ timeout", func(s *Spec) { s.Timeout = 31 * time.Minute }, true},
		{"env key with newline", func(s *Spec) { s.Env = map[string]string{"A\nB": "x"} }, true},
		{"valid", func(s *Spec) {}, false},
	}
	for _, tc := range cases {
		spec := &Spec{Image: "img", Argv: []string{"echo", "hi"}, Timeout: time.Minute}
		tc.mutate(spec)
		err := Validate(spec)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err=%v wantErr=%v", tc.name, err, tc.wantErr)
		}
	}
}

// TestOffBackendRequiresEnvAndWarns: the escape hatch must never be silent.
func TestOffBackendRequiresEnvAndWarns(t *testing.T) {
	if _, err := NewOff(); err == nil {
		t.Fatal("off backend started without ZERQON_SANDBOX=off")
	}
	t.Setenv("ZERQON_SANDBOX", "off")
	b, err := NewOff()
	if err != nil {
		t.Fatal(err)
	}
	spec := &Spec{Image: "x", Argv: echoArgv("host-run"), Timeout: 10 * time.Second}
	res, err := b.Exec(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Stdout), "host-run") {
		t.Fatalf("off backend output = %q", res.Stdout)
	}
}

// TestSelfTestFailsTheOffBackend: the loud backend cannot pass isolation -
// host env sealing holds only because execHost replaces the environment, but
// path confinement (host fs visible) must fail.
func TestSelfTestFailsTheOffBackend(t *testing.T) {
	t.Setenv("ZERQON_SANDBOX", "off")
	off, err := NewOff()
	if err != nil {
		t.Fatal(err)
	}
	st := &SelfTest{Backend: off}
	checks, err := st.Run(context.Background(), "ZERQON_HOST_CANARY", "leaked")
	if err != nil {
		t.Fatal(err)
	}
	if ok, why := Passed(checks); ok {
		t.Fatalf("off backend passed the isolation self-test: %s", why)
	}
}

// TestPolicyRunnerRefusesNonCommandTools: the sandbox is for commands; other
// tools run through the traffic pipeline instead (invariant 8 scope).
func TestPolicyRunnerRefusesNonCommandTools(t *testing.T) {
	t.Setenv("ZERQON_SANDBOX", "off")
	off, _ := NewOff()
	r := &PolicyRunner{Backend: off, TaskRoot: t.TempDir()}
	_, err := r.Exec(context.Background(), policyRequest("http", ""))
	if err == nil || !strings.Contains(err.Error(), "no command shape") {
		t.Fatalf("policy runner accepted a non-command tool: %v", err)
	}
}

// TestRunnerAPIRoundTrip exercises the zerqon-runner contract over HTTP with
// the off backend serving it.
func TestRunnerAPIRoundTrip(t *testing.T) {
	t.Setenv("ZERQON_SANDBOX", "off")
	off, err := NewOff()
	if err != nil {
		t.Fatal(err)
	}
	srv := startRunner(t, off, "runner-token")

	client := NewRunnerClient(srv.URL, "runner-token")
	if err := client.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker.txt")
	_ = os.WriteFile(marker, []byte("task data"), 0o600)
	res, err := client.Exec(context.Background(), &Spec{
		Image: "x", Argv: echoArgv("via-runner"),
		Timeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Stdout), "via-runner") {
		t.Fatalf("runner result = %+v", res)
	}
	_ = marker
	// Wrong token is rejected.
	bad := NewRunnerClient(srv.URL, "nope")
	if err := bad.Ping(context.Background()); err == nil {
		t.Fatal("runner accepted a wrong token")
	}
}
