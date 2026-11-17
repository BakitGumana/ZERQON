package web

// Scan queue tests (Session 4): enqueue when busy, list, remove, and
// auto-launch ordering when the slot frees.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/modules/vuln"
	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
)

func TestQueueLifecycleAndAutoLaunch(t *testing.T) {
	target := targetApp()
	defer target.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "q.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := New(st, "")
	srv.Registry = []core.Module{vuln.Headers{}}
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	// 1. empty queue
	resp, out := doJSON(t, "GET", api.URL+"/api/queue", nil)
	if resp.StatusCode != 200 || out["depth"] != float64(0) {
		t.Fatalf("queue should start empty: %d %v", resp.StatusCode, out)
	}

	// 2. start a scan via the normal path (it holds the slot)
	resp, out = doJSON(t, "POST", api.URL+"/api/scans", map[string]any{"target": target.URL, "mode": "safe"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("first scan: %d %v", resp.StatusCode, out)
	}
	firstID, _ := out["scan_id"].(string)

	// 3. queue two more while it runs
	resp, out = doJSON(t, "POST", api.URL+"/api/queue", map[string]any{"target": target.URL, "mode": "safe"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("enqueue: %d %v", resp.StatusCode, out)
	}
	q1, _ := out["queued"].(string)
	if q1 == "" {
		t.Fatal("queued id missing")
	}
	if _, out = doJSON(t, "POST", api.URL+"/api/queue", map[string]any{"target": target.URL, "mode": "safe"}); out["queued"] == "" {
		t.Fatal("second enqueue missing id")
	}

	// 4. depth reflects two pending
	_, out = doJSON(t, "GET", api.URL+"/api/queue", nil)
	if out["depth"] != float64(2) {
		t.Fatalf("depth should be 2: %v", out)
	}

	// 5. remove one
	resp, _ = doJSON(t, "DELETE", api.URL+"/api/queue/"+q1, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("remove: %d", resp.StatusCode)
	}
	_, out = doJSON(t, "GET", api.URL+"/api/queue", nil)
	if out["depth"] != float64(1) {
		t.Fatalf("depth should be 1 after removal: %v", out)
	}

	// 6. wait for the first scan to finish; the remaining queued scan must
	//    have launched automatically (status flips to completed afterwards)
	deadline := time.Now().Add(45 * time.Second)
	launched := false
	for time.Now().Before(deadline) {
		time.Sleep(500 * time.Millisecond)
		d, err := http.Get(api.URL + "/api/scans")
		if err != nil {
			continue
		}
		var scans []map[string]any
		err = json.NewDecoder(d.Body).Decode(&scans)
		d.Body.Close()
		if err != nil {
			continue
		}
		settled := 0
		for _, sc := range scans {
			if st, _ := sc["status"].(string); st == "completed" || st == "cancelled" || st == "failed" {
				settled++
			}
		}
		if settled >= 2 {
			launched = true
			break
		}
	}
	if !launched {
		t.Fatal("queued scan was never auto-launched after the first finished")
	}
	if firstID == "" {
		t.Fatal("first scan id missing")
	}
}
