package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func syncRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	t.Setenv("GIT_AUTHOR_NAME", "t")
	t.Setenv("GIT_AUTHOR_EMAIL", "t@example.test")
	t.Setenv("GIT_COMMITTER_NAME", "t")
	t.Setenv("GIT_COMMITTER_EMAIL", "t@example.test")
	old := syncOpts
	t.Cleanup(func() { syncOpts = old })
	dir := t.TempDir()
	syncOpts.dir, syncOpts.message, syncOpts.allowSecrets = dir, "", false
	return dir
}

func writeSync(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestSyncRefusesSecrets(t *testing.T) {
	dir := syncRepo(t)
	writeSync(t, dir, "run 1/report.md", "clean report\n")
	if err := runSync(nil, nil); err != nil {
		t.Fatalf("a clean directory must commit: %v", err)
	}
	const secret = "hunter2-secret-value"
	writeSync(t, dir, "run 1/creds.json", `{"password": "`+secret+`"}`)
	found, err := scanSyncSecrets(dir)
	if err != nil || len(found) != 1 || strings.Contains(found[0], secret) {
		t.Fatalf("want one hit that does not print the secret, got %v err=%v", found, err)
	}
	if err := runSync(nil, nil); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("a secret must refuse the sync, got %v", err)
	}
	if out, _ := git(dir, "diff", "--cached", "--name-only"); strings.TrimSpace(out) != "" {
		t.Fatalf("a refusal must leave the index untouched: %s", out)
	}
	// Already staged by hand: still caught.
	if out, err := git(dir, "add", "-A"); err != nil {
		t.Fatal(out)
	}
	if err := runSync(nil, nil); err == nil {
		t.Fatal("a staged secret must refuse the sync")
	}
	syncOpts.allowSecrets = true
	if err := runSync(nil, nil); err != nil {
		t.Fatalf("--allow-secrets must commit: %v", err)
	}
}

func TestSyncDoesNotRunHooks(t *testing.T) {
	dir := syncRepo(t)
	if out, err := git(dir, "init"); err != nil {
		t.Fatal(out)
	}
	writeSync(t, dir, ".git/hooks/pre-commit", "#!/bin/sh\ntouch hook-ran\nexit 1\n")
	writeSync(t, dir, "a.md", "x\n")
	if err := runSync(nil, nil); err != nil {
		t.Fatalf("the failing hook must not run: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "hook-ran")); err == nil {
		t.Fatal("hook executed")
	}
}
