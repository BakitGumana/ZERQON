package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleSource = `package main

import "fmt"

func main() {
	fmt.Println("hello")
	token := os.Getenv("SECRET")
	fmt.Println(token)
}
`

func writeTaskFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	abs := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readTaskFile(t *testing.T, dir, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestPatchModifiesWithBackup(t *testing.T) {
	dir := t.TempDir()
	writeTaskFile(t, dir, "app/main.go", sampleSource)
	env := &Env{TaskDir: dir}

	diff := "--- a/app/main.go\n+++ b/app/main.go\n@@ -6,7 +6,7 @@ func main() {\n \tfmt.Println(\"hello\")\n-\ttoken := os.Getenv(\"SECRET\")\n+\ttoken := readSecret()\n \tfmt.Println(token)\n }\n"
	res, err := (&Patch{}).Run(context.Background(), env, json.RawMessage(`{"diff":`+jsonQuote(diff)+`}`))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	got := readTaskFile(t, dir, "app/main.go")
	if !strings.Contains(got, "readSecret()") || strings.Contains(got, "os.Getenv(\"SECRET\")") {
		t.Fatalf("patch not applied:\n%s", got)
	}
	// Backup holds the original.
	if bak := readTaskFile(t, dir, "app/main.go.bak"); !strings.Contains(bak, "os.Getenv(\"SECRET\")") {
		t.Fatalf("backup wrong:\n%s", bak)
	}
	if !strings.Contains(res.Summary, "1/1") {
		t.Fatalf("summary: %s", res.Summary)
	}
}

func TestPatchCreatesNewFile(t *testing.T) {
	dir := t.TempDir()
	env := &Env{TaskDir: dir}
	diff := "--- /dev/null\n+++ b/app/secret.go\n@@ -0,0 +1,3 @@\n+package main\n+\n+func readSecret() string { return \"\" }\n"
	if _, err := (&Patch{}).Run(context.Background(), env, json.RawMessage(`{"diff":`+jsonQuote(diff)+`}`)); err != nil {
		t.Fatalf("run: %v", err)
	}
	got := readTaskFile(t, dir, "app/secret.go")
	if !strings.Contains(got, "func readSecret") {
		t.Fatalf("created file wrong:\n%s", got)
	}
}

func TestPatchAppliesAtDriftedPosition(t *testing.T) {
	// The stated line is off by two; the drift search still lands it.
	// Hunk context = the two CONSECUTIVE file lines 7-8.
	dir := t.TempDir()
	writeTaskFile(t, dir, "app/main.go", sampleSource)
	env := &Env{TaskDir: dir}
	diff := "--- a/app/main.go\n+++ b/app/main.go\n@@ -10,2 +10,2 @@\n \ttoken := os.Getenv(\"SECRET\")\n-\tfmt.Println(token)\n+\tfmt.Println(\"[redacted]\")\n"
	if _, err := (&Patch{}).Run(context.Background(), env, json.RawMessage(`{"diff":`+jsonQuote(diff)+`}`)); err != nil {
		t.Fatalf("drifted patch must apply: %v", err)
	}
	if got := readTaskFile(t, dir, "app/main.go"); !strings.Contains(got, "[redacted]") {
		t.Fatalf("not applied:\n%s", got)
	}
}

func TestPatchRefusesRealMismatch(t *testing.T) {
	dir := t.TempDir()
	writeTaskFile(t, dir, "app/main.go", sampleSource)
	env := &Env{TaskDir: dir}
	// Context that exists NOWHERE in the file: the whole call fails.
	diff := "--- a/app/main.go\n+++ b/app/main.go\n@@ -1,3 +1,3 @@\n-some line that is not there\n+replacement\n"
	if _, err := (&Patch{}).Run(context.Background(), env, json.RawMessage(`{"diff":`+jsonQuote(diff)+`}`)); err == nil {
		t.Fatal("mismatch must fail the whole patch, not apply partially")
	}
	// The original is untouched after the failure.
	if got := readTaskFile(t, dir, "app/main.go"); got != sampleSource {
		t.Fatal("failed patch modified the file")
	}
}

func TestPatchConfinement(t *testing.T) {
	dir := t.TempDir()
	env := &Env{TaskDir: dir}
	diff := "--- /dev/null\n+++ b/../../../etc/evil.txt\n@@ -0,0 +1,1 @@\n+pwned\n"
	if _, err := (&Patch{}).Run(context.Background(), env, json.RawMessage(`{"diff":`+jsonQuote(diff)+`}`)); err == nil {
		t.Fatal("path escape must be refused")
	}
}

func TestPatchFromSourceFile(t *testing.T) {
	dir := t.TempDir()
	writeTaskFile(t, dir, "app/main.go", sampleSource)
	diff := "--- a/app/main.go\n+++ b/app/main.go\n@@ -6,4 +6,4 @@\n \tfmt.Println(\"hello\")\n \ttoken := os.Getenv(\"SECRET\")\n-\tfmt.Println(token)\n+\tfmt.Println(\"ok\")\n }\n"
	writeTaskFile(t, dir, "changes.patch", diff)
	env := &Env{TaskDir: dir}
	if _, err := (&Patch{}).Run(context.Background(), env, json.RawMessage(`{"source":"changes.patch"}`)); err != nil {
		t.Fatalf("run: %v", err)
	}
	if got := readTaskFile(t, dir, "app/main.go"); !strings.Contains(got, "\"ok\"") {
		t.Fatalf("source patch not applied:\n%s", got)
	}
}

func TestPatchDeletion(t *testing.T) {
	dir := t.TempDir()
	writeTaskFile(t, dir, "app/old.go", "package main\n")
	env := &Env{TaskDir: dir}
	diff := "--- a/app/old.go\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-package main\n"
	if _, err := (&Patch{}).Run(context.Background(), env, json.RawMessage(`{"diff":`+jsonQuote(diff)+`}`)); err != nil {
		t.Fatalf("run: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "app/old.go")); !os.IsNotExist(err) {
		t.Fatal("file not deleted")
	}
	// Backup survives the deletion.
	if bak := readTaskFile(t, dir, "app/old.go.bak"); !strings.Contains(bak, "package main") {
		t.Fatal("backup missing")
	}
}

func TestPatchIsRiskWrite(t *testing.T) {
	if (&Patch{}).Risk() != RiskWrite {
		t.Fatal("patch must be RiskWrite: it changes source the operator will run")
	}
}

// jsonQuote marshals a string as a JSON string literal.
func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
