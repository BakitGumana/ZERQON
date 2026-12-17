package web

// The capabilities surface: the operator's answer to "what can the AI do".
// The chat endpoint renders the SAME registry a chat turn builds (so the
// panel can never drift from what the model gets), and the guardrail keeps
// target/platform specifics out of the operator-facing summaries - the same
// discipline the corpus and playbook guardrails enforce.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type capabilityRow struct {
	Name      string `json:"name"`
	Summary   string `json:"summary"`
	Risk      string `json:"risk"`
	InProcess bool   `json:"in_process"`
}

func fetchCapabilities(t *testing.T, path string) []capabilityRow {
	t.Helper()
	srv := New(nil, "")
	req := httptest.NewRequest("GET", path, nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s = %d: %s", path, rec.Code, rec.Body.String())
	}
	var body struct {
		Tools []capabilityRow `json:"tools"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body.Tools
}

func TestChatCapabilitiesListsTheChatKit(t *testing.T) {
	tools := fetchCapabilities(t, "/api/v2/chat/capabilities")
	if len(tools) == 0 {
		t.Fatal("no capabilities listed")
	}
	have := map[string]capabilityRow{}
	for _, c := range tools {
		have[c.Name] = c
	}
	// The core in-process kit plus the shaped recon/discovery tiers.
	for _, want := range []string{"http", "files", "sub_enum", "dns_lookup", "port_scan", "http_probe", "dir_fuzz", "vuln_scan"} {
		if _, ok := have[want]; !ok {
			t.Errorf("chat capabilities missing %q", want)
		}
	}
	// The chat loop hides these from the model's catalog (chat IS the
	// operator channel; webfetch strips the page source away) - the panel
	// must not list them either.
	for _, hidden := range []string{"ask_operator", "webfetch"} {
		if _, ok := have[hidden]; ok {
			t.Errorf("%q is hidden from the chat model but listed in capabilities", hidden)
		}
	}
	// Every row carries a plain sentence, never a bare name parroting.
	for _, c := range tools {
		if strings.TrimSpace(c.Summary) == "" {
			t.Errorf("tool %q has an empty summary", c.Name)
		}
		if c.Risk == "" {
			t.Errorf("tool %q has no risk grade", c.Name)
		}
	}
	// Heavy tier-3 tools stay hidden unless the heavy image is selected
	// (the test env does not select it).
	if _, ok := have["msf_run"]; ok {
		t.Error("heavy tool msf_run listed without the heavy worker image")
	}
}

func TestChatCapabilitiesHeavyTierNeedsTheHeavyImage(t *testing.T) {
	t.Setenv("ZERQON_WORKER_IMAGE", "zerqon-worker-heavy:dev")
	tools := fetchCapabilities(t, "/api/v2/chat/capabilities")
	have := map[string]bool{}
	for _, c := range tools {
		have[c.Name] = true
	}
	if !have["msf_run"] || !have["hydra_spray"] {
		t.Fatal("heavy tools not listed with the heavy worker image selected")
	}
}

// TestCapabilitiesNoTargetLiterals is the generality guardrail: the
// operator-facing summaries describe the PROCEDURE, never a specific target
// or campaign (the same ban the corpus and playbook guardrails enforce).
// Platform names a tool legitimately audits (wpscan -> WordPress) are
// allowed: they are the tool's documented scope, not a hardcoded target.
func TestCapabilitiesNoTargetLiterals(t *testing.T) {
	banned := []string{"base44", "scrubbed-target", "deadbeef1234", "attend."}
	for _, c := range fetchCapabilities(t, "/api/v2/chat/capabilities") {
		lower := strings.ToLower(c.Summary)
		for _, b := range banned {
			if strings.Contains(lower, b) {
				t.Errorf("tool %q summary mentions %q: %s", c.Name, b, c.Summary)
			}
		}
	}
}
