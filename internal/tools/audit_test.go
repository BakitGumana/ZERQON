package tools

// Phase D widening: the audit tier (waf_detect, tls_audit, cewl_wordlist)
// and the heavy AD tools (ad_certipy, ad_bloodhound). The wrappers' honest
// behavior is pinned here: shell-metacharacter guards before argv,
// wrapper-owned flags, `command -v` checks baked into the script, and the
// parsers that compact (or honestly pass through) the output.

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWAFDetectBuild(t *testing.T) {
	argv := build(t, WAFDetect{}, `{"url":"https://example.com"}`)
	joined := strings.Join(argv, " ")
	// The `command -v` guard runs before the tool: an absent binary is an
	// honest message, never a fake scan.
	if !strings.Contains(joined, "command -v wafw00f") || !strings.Contains(joined, "wafw00f -a 'https://example.com'") {
		t.Fatalf("argv = %v", argv)
	}
	if _, err := (WAFDetect{}).BuildCommand([]byte(`{"url":"https://a;b.com"}`)); err == nil {
		t.Fatal("metacharacter url accepted")
	}
	if _, err := (WAFDetect{}).BuildCommand([]byte(`{}`)); err == nil {
		t.Fatal("missing url accepted")
	}
}

func TestTLSAuditBuildAndParse(t *testing.T) {
	argv := build(t, TLSAudit{}, `{"host":"example.com:443"}`)
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "command -v testssl.sh") || !strings.Contains(joined, "--jsonfile-") || !strings.Contains(joined, "testssl.sh --quiet --jsonfile- --color 0 'example.com:443'") {
		t.Fatalf("argv = %v", argv)
	}
	// The parser compacts testssl's array to id/severity/finding.
	out, err := (TLSAudit{}).ParseOutput([]byte(`[{"id":"cert_chain_of_trust","severity":"ok","finding":"OK","ciphertext":"x"},{"id":"sweet32","severity":"low","finding":"Vulnerable"}]`))
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	var findings []map[string]string
	if err := json.Unmarshal(out, &findings); err != nil {
		t.Fatalf("output not compacted: %s", out)
	}
	if len(findings) != 2 || findings[0]["id"] != "cert_chain_of_trust" || findings[0]["ciphertext"] != "" {
		t.Fatalf("compact shape wrong: %+v", findings)
	}
	// Non-JSON (the honest "not installed" line) passes through untouched.
	raw := []byte("testssl.sh is not installed in this worker image - tls_audit cannot run")
	if out, _ := (TLSAudit{}).ParseOutput(raw); string(out) != string(raw) {
		t.Fatalf("honest text was mangled: %s", out)
	}
	if _, err := (TLSAudit{}).BuildCommand([]byte(`{"host":"a;b"}`)); err == nil {
		t.Fatal("metacharacter host accepted")
	}
}

func TestCEWLWordlistBuildAndParse(t *testing.T) {
	argv := build(t, CEWLWordlist{}, `{"url":"https://example.com","depth":3,"min_length":6}`)
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "command -v cewl") || !strings.Contains(joined, "cewl -d 3 -m 6 -w /task/cewl.txt 'https://example.com'") {
		t.Fatalf("argv = %v", argv)
	}
	// Defaults.
	argv = build(t, CEWLWordlist{}, `{"url":"https://example.com"}`)
	if !strings.Contains(strings.Join(argv, " "), "cewl -d 2 -m 5 -w /task/cewl.txt") {
		t.Fatalf("defaults not wired: %v", argv)
	}
	// Guards.
	if _, err := (CEWLWordlist{}).BuildCommand([]byte(`{"url":"https://x.com","depth":9}`)); err == nil {
		t.Fatal("depth 9 accepted")
	}
	if _, err := (CEWLWordlist{}).BuildCommand([]byte(`{"url":"https://x.com","min_length":2}`)); err == nil {
		t.Fatal("min_length 2 accepted")
	}
	if _, err := (CEWLWordlist{}).BuildCommand([]byte(`{"url":"https://a;b.com"}`)); err == nil {
		t.Fatal("metacharacter url accepted")
	}
	// The parser returns {path, words} when the count is numeric.
	out, err := (CEWLWordlist{}).ParseOutput([]byte("1234\n"))
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("not json: %s", out)
	}
	if parsed["path"] != "/task/cewl.txt" || parsed["words"].(float64) != 1234 {
		t.Fatalf("parsed = %+v", parsed)
	}
	// Non-numeric (the honest refusal line) passes through untouched.
	raw := []byte("cewl is not installed in this worker image - cewl_wordlist cannot run")
	if out, _ := (CEWLWordlist{}).ParseOutput(raw); string(out) != string(raw) {
		t.Fatalf("honest text was mangled: %s", out)
	}
}

func TestADCertipyBuild(t *testing.T) {
	argv := build(t, ADCertipy{}, `{"args":["find","-u","user@corp.local","-p","P@ss'w0rd!"]}`)
	if strings.Join(argv, " ") != "certipy find -u user@corp.local -p P@ss'w0rd!" {
		t.Fatalf("argv = %v", argv)
	}
	// Guards: metacharacters and caps.
	if _, err := (ADCertipy{}).BuildCommand([]byte(`{"args":["find;rm","-rf","/"]}`)); err == nil {
		t.Fatal("metacharacter arg accepted")
	}
	many := make([]string, 17)
	raw, _ := json.Marshal(map[string]any{"args": many})
	if _, err := (ADCertipy{}).BuildCommand(raw); err == nil {
		t.Fatal("17-token args accepted")
	}
	if _, err := (ADCertipy{}).BuildCommand([]byte(`{}`)); err == nil {
		t.Fatal("missing args accepted")
	}
	if (ADCertipy{}).Risk() != RiskWrite {
		t.Fatal("ad_certipy must be RiskWrite (it can change AD state)")
	}
}

func TestADBloodHoundBuild(t *testing.T) {
	argv := build(t, ADBloodHound{}, `{"domain":"corp.local","username":"x","password":"p'w","dc":"dc.corp.local"}`)
	joined := strings.Join(argv, " ")
	// Default collection, --zip so the graphs land in /task, dc pinned.
	if !strings.Contains(joined, "bloodhound-python -c Default -d corp.local -u x -p p'w --zip -dc dc.corp.local") {
		t.Fatalf("argv = %v", argv)
	}
	// Explicit collection.
	argv = build(t, ADBloodHound{}, `{"domain":"corp.local","username":"x","collection":"DCOnly"}`)
	if !strings.Contains(strings.Join(argv, " "), "-c DCOnly") {
		t.Fatalf("collection not wired: %v", argv)
	}
	// Guards.
	if _, err := (ADBloodHound{}).BuildCommand([]byte(`{"domain":"corp.local"}`)); err == nil {
		t.Fatal("missing username accepted")
	}
	if _, err := (ADBloodHound{}).BuildCommand([]byte(`{"domain":"a;b.local","username":"x"}`)); err == nil {
		t.Fatal("metacharacter domain accepted")
	}
	if (ADBloodHound{}).Risk() != RiskWrite {
		t.Fatal("ad_bloodhound must be RiskWrite (mass AD reads)")
	}
}

func TestCrackHashBuild(t *testing.T) {
	argv := build(t, CrackHash{}, `{"hashes":["$6$abc...","$2y$10$..."],"wordlist":"/task/words.txt","format":"Raw-SHA256","rules":true}`)
	joined := strings.Join(argv, " ")
	// Wordlist (task-path validated), format, rules, then the show pass.
	for _, want := range []string{
		"john --wordlist='/task/words.txt'", "--format='Raw-SHA256'", "--rules",
		"john --show /tmp/h.txt",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("argv missing %q: %s", want, joined)
		}
	}
	// Defaults: no format, no rules.
	argv = build(t, CrackHash{}, `{"hashes":["$6$a"],"wordlist":"/task/w.txt"}`)
	joined = strings.Join(argv, " ")
	if strings.Contains(joined, "--format") || strings.Contains(joined, "--rules") {
		t.Fatalf("optional flags leaked into defaults: %s", joined)
	}
	// Guards.
	if _, err := (CrackHash{}).BuildCommand([]byte(`{"hashes":["$6$a"],"wordlist":"/etc/passwd"}`)); err == nil {
		t.Fatal("non-task wordlist accepted")
	}
	// validateHash rejects control characters (printable-ASCII rule); `$`
	// and `;` inside a hash are fine by design - the value travels sh-quoted.
	if _, err := (CrackHash{}).BuildCommand([]byte(`{"hashes":["$6$a\n;rm"],"wordlist":"/task/w.txt"}`)); err == nil {
		t.Fatal("control character in hash accepted")
	}
	many := make([]string, 21)
	raw, _ := json.Marshal(map[string]any{"hashes": many, "wordlist": "/task/w.txt"})
	if _, err := (CrackHash{}).BuildCommand(raw); err == nil {
		t.Fatal("21-hash batch accepted")
	}
	if _, err := (CrackHash{}).BuildCommand([]byte(`{"hashes":["$6$a"]}`)); err == nil {
		t.Fatal("missing wordlist accepted (cracking without a wordlist is not this tool)")
	}
	if (CrackHash{}).Risk() != RiskRead {
		t.Fatal("crack_hash is offline compute - RiskRead")
	}
}
