package web

// Mission API contract (Session 7): missions resolve to the internal
// ladder, the pentester mission enforces its confirmation server-side,
// and legacy mode-only bodies keep working. The console runs one scan at
// a time, so each case gets its own server + target.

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

	t.Run("pentester requires permission AND the typed phrase", func(t *testing.T) {
		api, st := wsTestServer(t)
		target := targetApp()
		defer target.Close()

		// no confirm phrase
		resp, _ := postScan(t, api.URL, map[string]any{"target": target.URL, "mission": "pentester", "permission": true})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("pentester without confirm: %d, want 403", resp.StatusCode)
		}
		// wrong phrase
		resp2, _ := postScan(t, api.URL, map[string]any{"target": target.URL, "mission": "pentester", "permission": true, "confirm": "yes"})
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("pentester with wrong phrase: %d, want 403", resp2.StatusCode)
		}
		// phrase without permission
		resp3, _ := postScan(t, api.URL, map[string]any{"target": target.URL, "mission": "pentester", "permission": false, "confirm": "I have permission"})
		if resp3.StatusCode != http.StatusForbidden {
			t.Fatalf("pentester without permission: %d, want 403", resp3.StatusCode)
		}
		// permission + phrase (typed with slop must still match after trim)
		resp4, out4 := postScan(t, api.URL, map[string]any{
			"target": target.URL, "mission": "pentester",
			"permission": true, "confirm": "  I have permission  ",
		})
		if resp4.StatusCode != http.StatusAccepted {
			t.Fatalf("pentester with confirm: %d", resp4.StatusCode)
		}
		sid, _ := out4["scan_id"].(string)
		row, _ := st.GetScan(sid)
		if row == nil || row.Mode != "active" {
			t.Errorf("pentester ladder: want active, got %+v", row)
		}
	})

	t.Run("legacy mode-only bodies keep working and map to a mission", func(t *testing.T) {
		api, st := wsTestServer(t)
		target := targetApp()
		defer target.Close()
		resp, out := postScan(t, api.URL, map[string]any{"target": target.URL, "mode": "aggressive", "permission": true})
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

func TestMissionQueueRejectsUnconfirmedPentester(t *testing.T) {
	api, _ := wsTestServer(t)
	target := targetApp()
	defer target.Close()

	// queue path must fail LOUDLY at add time (not silently at pop)
	resp, _ := doJSON(t, "POST", api.URL+"/api/queue", map[string]any{
		"target": target.URL, "mission": "pentester", "permission": true,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("queue pentester without confirm: %d, want 403", resp.StatusCode)
	}
}
