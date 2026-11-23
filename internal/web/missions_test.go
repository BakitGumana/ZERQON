package web

// Mission API contract (Session 7): missions resolve to the internal
// ladder, every mission starts unconditionally (the operator's launch is
// the decision), and legacy mode-only bodies keep working. The console
// runs one scan at a time, so each case gets its own server + target.

import (
	"net/http"
	"strings"
	"testing"
)

func postScan(t *testing.T, apiURL string, body map[string]any) (*http.Response, map[string]any) {
	t.Helper()
	return doJSON(t, "POST", apiURL+"/api/scans", body)
}

func readRespBody(out map[string]any) string {
	if out == nil {
		return ""
	}
	if e, ok := out["error"].(string); ok {
		return e
	}
	return ""
}

func TestMissionAPIContract(t *testing.T) {
	t.Run("analyst resolves to the safe ladder", func(t *testing.T) {
		api, st := wsTestServer(t)
		target := targetApp()
		defer target.Close()
		resp, out := postScan(t, api.URL, map[string]any{"target": target.URL, "mission": "analyst"})
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("analyst: %d", resp.StatusCode)
		}
		sid, _ := out["scan_id"].(string)
		row, err := st.GetScan(sid)
		if err != nil || row == nil {
			t.Fatalf("scan row: %v", err)
		}
		if row.Mode != "safe" {
			t.Errorf("analyst ladder: mode %q, want safe", row.Mode)
		}
	})

	t.Run("recon resolves to the passive ladder", func(t *testing.T) {
		api, st := wsTestServer(t)
		target := targetApp()
		defer target.Close()
		resp, out := postScan(t, api.URL, map[string]any{"target": target.URL, "mission": "recon"})
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("recon: %d", resp.StatusCode)
		}
		sid, _ := out["scan_id"].(string)
		row, _ := st.GetScan(sid)
		if row == nil || row.Mode != "passive" {
			t.Errorf("recon ladder: want passive, got %+v", row)
		}
	})

	t.Run("unknown mission is a 400 with a helpful message", func(t *testing.T) {
		api, _ := wsTestServer(t)
		target := targetApp()
		defer target.Close()
		resp, out := postScan(t, api.URL, map[string]any{"target": target.URL, "mission": "roast"})
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("unknown mission: %d, want 400", resp.StatusCode)
		}
		if !strings.Contains(readRespBody(out), "recon|analyst") {
			t.Error("unknown-mission message unhelpful")
		}
	})

	t.Run("pentester starts with no confirmation at all", func(t *testing.T) {
		api, st := wsTestServer(t)
		target := targetApp()
		defer target.Close()

		resp, out := postScan(t, api.URL, map[string]any{"target": target.URL, "mission": "pentester"})
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("pentester must start unconditionally: %d", resp.StatusCode)
		}
		sid, _ := out["scan_id"].(string)
		row, _ := st.GetScan(sid)
		if row == nil || row.Mode != "active" {
			t.Errorf("pentester ladder: want active, got %+v", row)
		}
	})

	t.Run("legacy mode-only bodies keep working and map to a mission", func(t *testing.T) {
		api, st := wsTestServer(t)
		target := targetApp()
		defer target.Close()
		resp, out := postScan(t, api.URL, map[string]any{"target": target.URL, "mode": "aggressive"})
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("legacy mode body: %d", resp.StatusCode)
		}
		sid, _ := out["scan_id"].(string)
		row, _ := st.GetScan(sid)
		if row == nil || row.Mode != "aggressive" {
			t.Fatalf("legacy mode not stored: %+v", row)
		}
		list, err := st.ListScans(10)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range list {
			if r.ID == sid && r.Mission != "auditor" {
				t.Errorf("legacy mission mapping: %q, want auditor", r.Mission)
			}
		}
	})
}

func TestMissionQueueAcceptsPentester(t *testing.T) {
	api, _ := wsTestServer(t)
	target := targetApp()
	defer target.Close()

	// the queue path accepts the exploitation mission like any other
	resp, _ := doJSON(t, "POST", api.URL+"/api/queue", map[string]any{
		"target": target.URL, "mission": "pentester",
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("queue pentester: %d, want 202", resp.StatusCode)
	}
}
