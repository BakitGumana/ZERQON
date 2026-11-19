package web

// Repeater workbench endpoint tests: free-form send (the deliberate scope
// decision), method whitelist, tab persistence + history cap.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRepeaterSendFreeForm(t *testing.T) {
	api, _ := wsTestServer(t)
	// the deliberate scope decision: the Repeater sends to ANY host the
	// operator types — the target here is an arbitrary httptest server
	// unrelated to any scan
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Echo-Method", r.Method)
		fmt.Fprintf(w, `{"echo":%q,"ua":%q}`, r.Method, r.Header.Get("User-Agent"))
	}))
	defer target.Close()

	resp, body := doJSON(t, "POST", api.URL+"/api/repeater/send", map[string]any{
		"method":  "GET",
		"url":     target.URL + "/anything",
		"headers": map[string]string{"X-Probe": "1"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("send: %d %v", resp.StatusCode, body)
	}
	if body["status"].(float64) != 200 {
		t.Errorf("echo status %v", body["status"])
	}
	hdrs := body["headers"].(map[string]any)
	if hdrs["X-Echo-Method"] != "GET" {
		t.Errorf("echo headers %v", hdrs)
	}
	if !strings.Contains(body["body"].(string), "echo") {
		t.Errorf("echo body %v", body["body"])
	}
}

func TestRepeaterSendValidations(t *testing.T) {
	api, _ := wsTestServer(t)
	// method whitelist
	resp, _ := doJSON(t, "POST", api.URL+"/api/repeater/send", map[string]any{
		"method": "TRACE", "url": "http://127.0.0.1:1/",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("TRACE: %d, want 400", resp.StatusCode)
	}
	// scheme restriction
	for _, u := range []string{"ftp://x.test/a", "not-a-url", ""} {
		resp, _ := doJSON(t, "POST", api.URL+"/api/repeater/send", map[string]any{"method": "GET", "url": u})
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("url %q: %d, want 400", u, resp.StatusCode)
		}
	}
}

func TestRepeaterTabsAndHistoryCap(t *testing.T) {
	api, _ := wsTestServer(t)

	// create
	resp, tab := doJSON(t, "POST", api.URL+"/api/repeater/tabs", map[string]any{
		"workspace_id": "default", "name": "login bypass", "method": "POST",
		"url": "https://x.test/login", "headers": `{"Content-Type":"application/json"}`, "body": `{"u":"a"}`,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %v", resp.StatusCode, tab)
	}
	id := tab["id"].(string)

	// update (draft autosave)
	resp2, up := doJSON(t, "PUT", api.URL+"/api/repeater/tabs/"+id, map[string]any{
		"name": "login bypass v2", "method": "POST", "url": "https://x.test/login?try=2",
		"headers": `{"Content-Type":"application/json"}`, "body": `{"u":"b"}`,
	})
	if resp2.StatusCode != http.StatusOK || up["url"] != "https://x.test/login?try=2" {
		t.Errorf("update: %d %v", resp2.StatusCode, up)
	}

	// history: send through the tab 25 times against a throwaway server;
	// the cap must keep only the newest 20
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	}))
	defer target.Close()
	for i := 0; i < 25; i++ {
		respS, bodyS := doJSON(t, "POST", api.URL+"/api/repeater/send", map[string]any{
			"tab_id": id, "method": "POST", "url": target.URL + "/p", "body": fmt.Sprintf(`{"i":%d}`, i),
		})
		if respS.StatusCode != http.StatusOK {
			t.Fatalf("send %d: %d %v", i, respS.StatusCode, bodyS)
		}
	}
	tabs := listTabs(t, api.URL)
	if len(tabs) != 1 {
		t.Fatalf("tabs %d, want 1", len(tabs))
	}
	hist := tabs[0]["history"].([]any)
	if len(hist) != 20 {
		t.Errorf("history %d entries, want capped 20", len(hist))
	}
	// newest first: the last send (i=24) is the top entry
	newest := hist[0].(map[string]any)
	if !strings.Contains(newest["req_body"].(string), "24") {
		t.Errorf("newest history entry %v, want the last send", newest)
	}

	// delete cascades
	respD, _ := doJSON(t, "DELETE", api.URL+"/api/repeater/tabs/"+id, nil)
	if respD.StatusCode != http.StatusOK {
		t.Errorf("delete: %d", respD.StatusCode)
	}
	if tabs := listTabs(t, api.URL); len(tabs) != 0 {
		t.Errorf("tabs after delete %d, want 0", len(tabs))
	}
}

func listTabs(t *testing.T, apiURL string) []map[string]any {
	t.Helper()
	req, _ := http.NewRequest("GET", apiURL+"/api/repeater/tabs?workspace_id=default", nil)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var got []map[string]any
	if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	return got
}
