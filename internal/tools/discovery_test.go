package tools

// Tier 2 discovery, shaped: wrapper-owned flags (nuclei -jsonl + severity,
// ffuf -json, dalfox --format json with --deep-domxss NEVER emitted,
// sqlmap batch level 2 risk 2), caps and enums, and the asklist that makes
// the state-changing scanners wait for the operator.

import (
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/policy"
)

func TestVulnScanBuild(t *testing.T) {
	argv := build(t, VulnScan{}, `{"url":"https://t.example","tags":["cve","web"],"severity_floor":"medium"}`)
	got := strings.Join(argv, " ")
	for _, want := range []string{"nuclei", "-jsonl", "-nc", "-silent", "-tags cve,web", "-severity medium"} {
		if !strings.Contains(got, want) {
			t.Fatalf("argv missing %q: %s", want, got)
		}
	}
	// Bad severity and tag cap.
	if _, err := (VulnScan{}).BuildCommand([]byte(`{"url":"https://t.example","severity_floor":"apocalyptic"}`)); err == nil {
		t.Fatal("bad severity accepted")
	}
	tags := strings.Repeat(`"a",`, 6) + `"b"`
	if _, err := (VulnScan{}).BuildCommand([]byte(`{"url":"https://t.example","tags":[` + tags + `]}`)); err == nil {
		t.Fatal("over-cap tags accepted")
	}
}

func TestDirFuzzBuild(t *testing.T) {
	// FUZZ appended when missing; default wordlist from the image.
	argv := build(t, DirFuzz{}, `{"url":"https://t.example/app"}`)
	got := strings.Join(argv, " ")
	if !strings.Contains(got, "-u https://t.example/app/FUZZ") || !strings.Contains(got, "-w /opt/wordlists/common.txt -json -s") {
		t.Fatalf("argv: %s", got)
	}
	// Explicit FUZZ keyword and wordlist pass through.
	argv = build(t, DirFuzz{}, `{"url":"https://t.example/?q=FUZZ","wordlist":"/task/wl.txt"}`)
	if !contains(argv, "https://t.example/?q=FUZZ", "/task/wl.txt") {
		t.Fatalf("argv: %v", argv)
	}
}

func TestXSSScanNeverDeepDOM(t *testing.T) {
	argv := build(t, XSSScan{}, `{"url":"https://t.example/?q=x"}`)
	got := strings.Join(argv, " ")
	if !strings.Contains(got, "dalfox url https://t.example/?q=x --format json") {
		t.Fatalf("argv: %s", got)
	}
	if strings.Contains(got, "deep-domxss") {
		t.Fatal("--deep-domxss must never be emitted (slow mode stays off)")
	}
}

func TestSQLiBuild(t *testing.T) {
	argv := build(t, SQLiTool{}, `{"url":"https://t.example/?id=1"}`)
	got := strings.Join(argv, " ")
	for _, want := range []string{"sqlmap", "-u https://t.example/?id=1", "--batch", "--level 2", "--risk 2"} {
		if !strings.Contains(got, want) {
			t.Fatalf("argv missing %q: %s", want, got)
		}
	}
}

func TestParamProbeAndLoudScanners(t *testing.T) {
	argv := build(t, ParamProbe{}, `{"url":"https://t.example"}`)
	if len(argv) != 3 || argv[0] != "sh" || !strings.Contains(argv[2], "arjun -u 'https://t.example' -m GET --stable -oJ") {
		t.Fatalf("argv: %v", argv)
	}
	argv = build(t, NiktoTool{}, `{"url":"https://t.example"}`)
	if !strings.Contains(argv[2], "nikto -h https://t.example -Format json -nolookup") {
		t.Fatalf("nikto argv: %v", argv)
	}
	argv = build(t, WPScanTool{}, `{"url":"https://t.example"}`)
	if !strings.Contains(argv[2], "wpscan --url https://t.example --format json --no-banner") {
		t.Fatalf("wpscan argv: %v", argv)
	}
}

func TestSploitSearchAndJWTBuild(t *testing.T) {
	argv := build(t, SploitSearch{}, `{"query":"nginx 1.24"}`)
	if strings.Join(argv, " ") != "searchsploit -j nginx 1.24" {
		t.Fatalf("argv: %v", argv)
	}
	if _, err := (SploitSearch{}).BuildCommand([]byte(`{"query":"a;john"}`)); err == nil {
		t.Fatal("metacharacter query accepted")
	}
	argv = build(t, JWTTool{}, `{"token":"eyJhbGciOiJub25lIn0.eyJ1IjoxfQ.abc"}`)
	if len(argv) != 2 || argv[0] != "jwt_tool" {
		t.Fatalf("argv: %v", argv)
	}
}

// The asklist is argv-prefix precise: sqlmap and dalfox ask, httpx does not.
func TestDefaultAsklistMatchesWrappers(t *testing.T) {
	rules := policy.NewRules(policy.DefaultAsklist(), nil)
	ask := func(tool string, argv ...string) *policy.Match {
		return rules.Match(&policy.Call{Tool: tool, Command: argv})
	}
	if m := ask("sqli", "sqlmap", "-u", "https://t.example/?id=1", "--batch"); m == nil || m.Action != policy.ActionAsk {
		t.Fatalf("sqlmap call did not ask: %+v", m)
	}
	if m := ask("xss_scan", "dalfox", "url", "https://t.example", "--format", "json"); m == nil || m.Action != policy.ActionAsk {
		t.Fatalf("dalfox call did not ask: %+v", m)
	}
	if m := ask("http_probe", "sh", "-c", "printf ... | httpx -json"); m != nil {
		t.Fatalf("httpx probe wrongly asks: %+v", m)
	}
	if m := ask("sploit_search", "searchsploit", "-j", "nginx"); m != nil {
		t.Fatalf("offline search wrongly asks: %+v", m)
	}
}

func TestChatKitRegistersDiscovery(t *testing.T) {
	reg, err := ChatKit()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"vuln_scan", "dir_fuzz", "param_probe", "xss_scan", "sqli", "nikto", "wpscan", "sploit_search", "jwt_tool"} {
		if _, ok := reg.Get(name); !ok {
			t.Fatalf("ChatKit lost %s", name)
		}
	}
	// Write-risk scanners keep their grade (the asklist keys on their argv,
	// the catalog tells the model what they do).
	if e, _ := reg.Get("sqli"); e.Tool.Risk() != RiskWrite {
		t.Fatal("sqli must stay RiskWrite")
	}
	if e, _ := reg.Get("xss_scan"); e.Tool.Risk() != RiskWrite {
		t.Fatal("xss_scan must stay RiskWrite")
	}
	if e, _ := reg.Get("sploit_search"); e.Tool.Risk() != RiskRead {
		t.Fatal("offline search must stay RiskRead")
	}
}
