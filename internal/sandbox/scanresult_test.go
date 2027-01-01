package sandbox

import (
	"context"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/policy"
)

const ffufBanner = "Matcher : Response status: 200-299\n____\n\n\r\x1b[2K:: Progress: [2/2] :: Job [1/1] :: 0 req/sec :: Duration: [0:00:00] :: Errors: 0 ::"

func progress(sent, total, failed string) string {
	return ffufBanner + "\r\x1b[2K:: Progress: [" + sent + "/" + total + "] :: Job [1/1] :: 0 req/sec :: Duration: [0:00:00] :: Errors: " + failed + " ::"
}

func TestDescribeScanTellsFailureFromNothingFound(t *testing.T) {
	ffuf := []string{"ffuf", "-u", "https://t.example/FUZZ"}
	for name, tc := range map[string]struct {
		argv           []string
		stdout, stderr string
		exit, wantExit int
		want, not      string
	}{
		"every request failed": {ffuf, "", progress("13", "13", "13"), 0, 1, "SCAN FAILED: all 13", ""},
		"some failed":          {ffuf, "", progress("13", "13", "4"), 0, 0, "4 of them got no response", "SCAN FAILED"},
		"cut short":            {ffuf, "", progress("5", "13", "0"), 0, 0, "5 of 13 paths sent", "SCAN FAILED"},
		"nothing matched":      {ffuf, "", progress("13", "13", "0"), 0, 0, "13 paths answered, none matched", "no response"},
		"a hit":                {ffuf, "\r\x1b[2Ka   [Status: 200]\x1b[0m\n", progress("13", "13", "0"), 0, 0, "a   [Status: 200]", "Progress"},
		"usage error":          {ffuf, "", "flag provided but not defined", 1, 1, "flag provided", "SCAN"},
		"quiet scanner":        {[]string{"/usr/bin/nuclei", "-silent"}, "", "", 0, 0, "the target never answered", ""},
		"other tools":          {[]string{"true"}, "", "", 0, 0, "", "no output"},
		"script with loopback": {[]string{"bash", "-c", "curl http://127.0.0.1:80/"}, "x", "", 0, 0, "inside a container", ""},
		"script without":       {[]string{"bash", "-c", "curl https://t.example/"}, "x", "", 0, 0, "x", "container"},
	} {
		out, exit := describeScan(tc.argv, []byte(tc.stdout), []byte(tc.stderr), tc.exit)
		if exit != tc.wantExit || !strings.Contains(string(out), tc.want) || (tc.not != "" && strings.Contains(string(out), tc.not)) {
			t.Errorf("%s: exit=%d output=%q", name, exit, out)
		}
	}
}

func TestLoopbackTarget(t *testing.T) {
	for cmd, want := range map[string]bool{
		"ffuf -u http://127.0.0.1:8080/FUZZ -w /w":                     true,
		"nuclei -u http://localhost:3000":                              true,
		"nmap -sT -p 80 127.0.0.1":                                     true,
		"httpx -u [::1]:80":                                            true,
		"ffuf -u https://t.example/FUZZ -x http://127.0.0.1:9":         true,
		"sqlmap --proxy http://127.0.0.1:9 -u https://t.example/?id=1": false,
		"ffuf -u https://localhost.example/FUZZ":                       false,
		"bash -c curl http://127.0.0.1/":                               false,
		"semgrep --config auto /task/":                                 false,
	} {
		if got := loopbackTarget(strings.Fields(cmd)) != ""; got != want {
			t.Errorf("%q: loopback=%v, want %v", cmd, got, want)
		}
	}
}

type scriptedBackend struct {
	argv []string
	res  Result
}

func (b *scriptedBackend) Exec(_ context.Context, s *Spec) (*Result, error) {
	b.argv = s.Argv
	return &b.res, nil
}
func (b *scriptedBackend) Name() string               { return "scripted" }
func (b *scriptedBackend) Ping(context.Context) error { return nil }

// The runner refuses a local target before it starts a container, and makes a
// silent ffuf say that it failed.
func TestPolicyRunnerReportsScansHonestly(t *testing.T) {
	b := &scriptedBackend{res: Result{Stderr: []byte(progress("3", "3", "3"))}}
	r := &PolicyRunner{Backend: b, Image: "test-image", TaskRoot: t.TempDir(), Net: NetOpen}
	run := func(target string) (*policy.ExecOutcome, error) {
		return r.Exec(context.Background(), &policy.Request{TaskID: "t1", Call: &policy.Call{Tool: "dir_fuzz",
			Command: []string{"ffuf", "-u", target, "-w", "/w", "-s"}}})
	}
	if _, err := run("http://127.0.0.1:8080/FUZZ"); err == nil || !strings.Contains(err.Error(), "http or batch_probe") || b.argv != nil {
		t.Fatalf("err=%v argv=%v, want a refusal that names the tools that work", err, b.argv)
	}
	out, err := run("https://t.example/FUZZ")
	if err != nil || out.ExitCode != 1 || !strings.Contains(string(out.Output), "SCAN FAILED") {
		t.Fatalf("out=%+v err=%v, want a failed scan", out, err)
	}
	for _, a := range b.argv {
		if a == "-s" {
			t.Error("ffuf still runs silent")
		}
	}
}
