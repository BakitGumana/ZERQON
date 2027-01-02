package tools

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The script's contract is its exit code and what it says, so it is run for
// real against stub sources.
func TestWaybackScriptAccountsForFailures(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	const ok, silent, logged, dead = "echo https://e.test/a", "exit 0", "echo lookup failed >&2", "echo cannot exec >&2; exit 127"
	for name, tc := range map[string]struct {
		gau, wayback string
		wantFail     bool
		out, errOut  string
	}{
		"both yield":               {ok, ok, false, "https://e.test/a", ""},
		"one source broken":        {ok, dead, false, "https://e.test/a", "waybackurls failed (exit 127): cannot exec"},
		"both broken":              {dead, dead, true, "", "gau failed (exit 127)"},
		"error logged, exit 0":     {logged, silent, true, "", "gau failed (exit 0): lookup failed"},
		"silence is not a verdict": {silent, silent, false, "", "no archived URLs returned"},
		"routine log lines":        {`echo 'level=warning msg="error reading config: x"' >&2; echo level=info >&2`, silent, false, "", "no archived URLs returned"},
		"warning beside results":   {logged, ok, false, "https://e.test/a", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for bin, body := range map[string]string{"gau": tc.gau, "waybackurls": tc.wayback} {
				if err := os.WriteFile(filepath.Join(dir, bin), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			argv := build(t, WaybackTool{}, `{"domain":"e.test"}`)
			cmd := exec.Command(sh, argv[1:]...)
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			var out, errOut bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errOut
			if failed := cmd.Run() != nil; failed != tc.wantFail {
				t.Errorf("failed = %v, want %v (stderr %q)", failed, tc.wantFail, errOut.String())
			}
			if !strings.Contains(out.String(), tc.out) || tc.out == "" && out.Len() > 0 {
				t.Errorf("stdout = %q, want %q", out.String(), tc.out)
			}
			if !strings.Contains(errOut.String(), tc.errOut) || tc.errOut == "" && errOut.Len() > 0 {
				t.Errorf("stderr = %q, want %q", errOut.String(), tc.errOut)
			}
		})
	}
}
