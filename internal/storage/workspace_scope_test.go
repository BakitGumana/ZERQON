package storage

// C9 workspace-scope storage tests: the scope definition round-trips and
// headers_json is write-only - reads expose presence, never values.

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkspaceScopeRoundTrip(t *testing.T) {
	st, err := OpenFile(filepath.Join(t.TempDir(), "ws.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	w := &Workspace{
		ID: "ws-scope", Name: "Acme",
		ScopeAllow: "acme.com, *.acme.com", ScopeDeny: "/logout, /delete/*",
		ScopeSubdomains: true, ScopeEnforce: true,
		HeadersJSON: `{"X-API-Key":"SECRET"}`,
	}
	if err := st.CreateWorkspace(w); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetWorkspace("ws-scope")
	if err != nil || got == nil {
		t.Fatalf("get: %v", err)
	}
	if got.ScopeAllow != "acme.com, *.acme.com" || got.ScopeDeny != "/logout, /delete/*" {
		t.Errorf("scope patterns not stored: %+v", got)
	}
	if !got.ScopeSubdomains || !got.ScopeEnforce {
		t.Errorf("toggles not stored: %+v", got)
	}
	// write-only: the values never cross the JSON boundary - any client
	// (console, API consumer) sees presence, never the secret
	blob, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "SECRET") || strings.Contains(string(blob), "headers_json") {
		t.Errorf("headers_json leaked across the JSON boundary: %s", blob)
	}
	if !got.HeadersPresent {
		t.Error("headers_present must be true after a write")
	}

	// update edits the scope, never the headers
	got.ScopeAllow = "acme.com"
	got.HeadersJSON = "" // even an explicit zero here cannot clear via update
	if err := st.UpdateWorkspace(got); err != nil {
		t.Fatal(err)
	}
	got2, _ := st.GetWorkspace("ws-scope")
	if got2.ScopeAllow != "acme.com" {
		t.Errorf("scope update lost: %+v", got2)
	}
	if !got2.HeadersPresent {
		t.Error("UpdateWorkspace must not touch headers_json")
	}

	// clearing goes through the dedicated write-only path
	if err := st.UpdateWorkspaceHeaders("ws-scope", ""); err != nil {
		t.Fatal(err)
	}
	got3, _ := st.GetWorkspace("ws-scope")
	if got3.HeadersPresent {
		t.Error("headers must clear through the write-only path")
	}
}
