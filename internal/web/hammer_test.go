package web

// W3 API tests: job lifecycle (launch → progress → stop → re-launch),
// results windowing, promotion to a suspected finding on the linked scan,
// and wordlist upload/listing.

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func hammerAPI(t *testing.T) (api *httptest.Server, st *storage.Store) {
	t.Helper()
	st, err := storage.OpenFile(t.TempDir() + "\\hammer.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := New(st, "")
	api = httptest.NewServer(srv.Handler())
	t.Cleanup(api.Close)
	return api, st
}

func hammerTarget(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/admin") {
			_, _ = w.Write([]byte("ADMIN PANEL SECRET CONTENT"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("nothing here, move along"))
	}))
}

type hammerJobResp struct {
	Job struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		Total  int    `json:"total"`
		Done   int    `json:"done"`
		Errors int    `json:"errors"`
		ScanID string `json:"scan_id"`
	} `json:"job"`
	Results []struct {
		ID      int64  `json:"id"`
		URL     string `json:"url"`
		Status  int    `json:"status"`
		Matched bool   `json:"matched"`
	} `json:"results"`
	MatchedCount int   `json:"matched_count"`
	TotalCount   int   `json:"total_count"`
	NextSince    int64 `json:"next_since"`
	More         bool  `json:"more"`
}

func waitHammerDone(t *testing.T, api *httptest.Server, id string) hammerJobResp {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(150 * time.Millisecond)
		resp, err := api.Client().Get(api.URL + "/api/hammer/jobs/" + id)
		if err != nil {
			continue
		}
		var parsed hammerJobResp
		_ = json.NewDecoder(resp.Body).Decode(&parsed)
		resp.Body.Close()
		switch parsed.Job.Status {
		case "done", "stopped", "failed":
			return parsed
		}
	}
	t.Fatal("hammer job did not settle in 30s")
	return hammerJobResp{}
}

func launchHammer(t *testing.T, api *httptest.Server, targetURL, scanID string, words []string) string {
	t.Helper()
	body := map[string]any{
		"name":   "test job",
		"target": targetURL,
		"template": map[string]any{
			"method": "GET",
			"url":    targetURL + "/FUZZ",
		},
		"wordlists": []map[string]any{
			{"keyword": "FUZZ", "name": "test", "words": words},
		},
		"mode":    "sniper",
		"threads": 4,
		"rules": []map[string]any{
			{"scope": "status", "value": "200", "action": "match"},
		},
		"scan_id": scanID,
	}
	b, _ := json.Marshal(body)
	resp, err := api.Client().Post(api.URL+"/api/hammer/jobs", "application/json", strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("launch: %d", resp.StatusCode)
	}
	var launched struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&launched)
	if launched.ID == "" {
		t.Fatal("no job id returned")
	}
	return launched.ID
}

func TestHammerJobLifecycleAndWindowing(t *testing.T) {
	target := hammerTarget(t)
	defer target.Close()
	api, _ := hammerAPI(t)

	words := []string{"admin", "miss1", "miss2", "miss3"}
	id := launchHammer(t, api, target.URL, "", words)
	final := waitHammerDone(t, api, id)

	if final.Job.Status != "done" {
		t.Fatalf("status: %s", final.Job.Status)
	}
	if final.Job.Total != len(words) || final.Job.Done != len(words) {
		t.Fatalf("counters: total=%d done=%d (want %d)", final.Job.Total, final.Job.Done, len(words))
	}
	if final.MatchedCount != 1 {
		t.Fatalf("matched %d (want 1: only /admin answers 200)", final.MatchedCount)
	}

	// windowing: ?matched=1 narrows to the hit; ?since=<max id> is empty
	resp, err := api.Client().Get(api.URL + "/api/hammer/jobs/" + id + "?matched=1")
	if err != nil {
		t.Fatal(err)
	}
	var matchedOnly hammerJobResp
	_ = json.NewDecoder(resp.Body).Decode(&matchedOnly)
	resp.Body.Close()
	if len(matchedOnly.Results) != 1 || !strings.HasSuffix(matchedOnly.Results[0].URL, "/admin") {
		t.Fatalf("matched window: %+v", matchedOnly.Results)
	}
	// cursor past the last row → empty window
	resp, err = api.Client().Get(fmt.Sprintf("%s/api/hammer/jobs/%s?since=%d", api.URL, id, final.TotalCount))
	if err != nil {
		t.Fatal(err)
	}
	var after hammerJobResp
	_ = json.NewDecoder(resp.Body).Decode(&after)
	resp.Body.Close()
	if len(after.Results) != 0 {
		t.Fatalf("since-window not empty: %+v", after.Results)
	}
	// limit windows the front of the stream
	resp, err = api.Client().Get(fmt.Sprintf("%s/api/hammer/jobs/%s?limit=2", api.URL, id))
	if err != nil {
		t.Fatal(err)
	}
	var limited hammerJobResp
	_ = json.NewDecoder(resp.Body).Decode(&limited)
	resp.Body.Close()
	if len(limited.Results) != 2 {
		t.Fatalf("limit window: %d results (want 2)", len(limited.Results))
	}

	// stop path: a slow target, stopped mid-run → status "stopped", partial
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte("ok"))
	}))
	defer slow.Close()
	slowWords := make([]string, 20)
	for i := range slowWords {
		slowWords[i] = fmt.Sprintf("w%02d", i)
	}
	slowID := launchHammer(t, api, slow.URL, "", slowWords)
	time.Sleep(700 * time.Millisecond)
	stopResp, err := api.Client().Post(api.URL+"/api/hammer/jobs/"+slowID+"/stop", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	stopResp.Body.Close()
	finalSlow := waitHammerDone(t, api, slowID)
	if finalSlow.Job.Status != "stopped" {
		t.Fatalf("stop: status %s", finalSlow.Job.Status)
	}
	if finalSlow.Job.Done >= 20 {
		t.Fatalf("stop did not cut the run short (done=%d/20)", finalSlow.Job.Done)
	}

	// delete wipes the row (results cascade)
	delReq, err := http.NewRequest(http.MethodDelete, api.URL+"/api/hammer/jobs/"+slowID, nil)
	if err != nil {
		t.Fatal(err)
	}
	delResp, err := api.Client().Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	delResp.Body.Close()
	gone, err := api.Client().Get(api.URL + "/api/hammer/jobs/" + slowID)
	if err != nil {
		t.Fatal(err)
	}
	defer gone.Body.Close()
	if gone.StatusCode != http.StatusNotFound {
		t.Fatalf("deleted job still visible: %d", gone.StatusCode)
	}
}

func TestHammerPromotionCreatesSuspectedFinding(t *testing.T) {
	target := hammerTarget(t)
	defer target.Close()
	api, st := hammerAPI(t)

	// a real scan row must exist — the FK enforces it
	scanID := "scan-hammer-1"
	if err := st.CreateScan(&core.ScanResult{
		ID: scanID, Target: target.URL, Mode: "quick", Status: "completed",
		StartedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	id := launchHammer(t, api, target.URL, scanID, []string{"admin", "miss1"})
	final := waitHammerDone(t, api, id)
	if len(final.Results) == 0 {
		t.Fatal("no results recorded")
	}
	var hitID int64
	for _, res := range final.Results {
		if res.Matched {
			hitID = res.ID
		}
	}
	if hitID == 0 {
		t.Fatal("no matched result to promote")
	}

	body := fmt.Sprintf(`{"job_id":%q,"result_id":%d}`, id, hitID)
	resp, err := api.Client().Post(api.URL+"/api/hammer/promote", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("promote: %d", resp.StatusCode)
	}
	var promoted struct {
		FindingID string `json:"finding_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&promoted)
	if promoted.FindingID == "" {
		t.Fatal("no finding id")
	}

	// the finding lands on the linked scan as suspected / module hammer
	fFindings, err := st.ListFindings(scanID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fFindings {
		if f.ID == promoted.FindingID {
			found = true
			if f.Verdict != core.VerdictSuspected {
				t.Fatalf("verdict: %s (want suspected)", f.Verdict)
			}
			if f.Module != "hammer" {
				t.Fatalf("module: %s", f.Module)
			}
		}
	}
	if !found {
		t.Fatal("promoted finding not on the linked scan")
	}

	// promotion without a linked scan refuses
	noScanID := launchHammer(t, api, target.URL, "", []string{"admin"})
	finalNS := waitHammerDone(t, api, noScanID)
	if len(finalNS.Results) == 0 {
		t.Fatal("no results on scanless job")
	}
	body = fmt.Sprintf(`{"job_id":%q,"result_id":%d}`, noScanID, finalNS.Results[0].ID)
	resp2, err := api.Client().Post(api.URL+"/api/hammer/promote", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("scanless promotion accepted: %d", resp2.StatusCode)
	}
}

func TestHammerWordlistUploadAndList(t *testing.T) {
	t.Setenv("ZERQON_WORDLIST_DIR", t.TempDir())
	api, _ := hammerAPI(t)

	resp, err := api.Client().Post(api.URL+"/api/hammer/wordlists?name=custom.txt",
		"text/plain", strings.NewReader("admin\nbackup\n.git\n"))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 201 {
		t.Fatalf("upload: %d", resp.StatusCode)
	}
	resp.Body.Close()

	resp, err = api.Client().Get(api.URL + "/api/hammer/wordlists")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var listed struct {
		Wordlists []struct {
			Name  string `json:"name"`
			Lines int    `json:"lines"`
		} `json:"wordlists"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&listed)
	if len(listed.Wordlists) != 1 || listed.Wordlists[0].Name != "custom.txt" || listed.Wordlists[0].Lines != 3 {
		t.Fatalf("wordlist list: %+v", listed.Wordlists)
	}
}

func TestHammerLaunchWithDropFolderList(t *testing.T) {
	target := hammerTarget(t)
	defer target.Close()
	api, _ := hammerAPI(t)
	t.Setenv("ZERQON_WORDLIST_DIR", t.TempDir())

	// a list dropped into the folder launches by NAME only — the server
	// reads the words itself (the placeholder promise: drop a file, use it)
	drop := os.Getenv("ZERQON_WORDLIST_DIR")
	if err := os.WriteFile(filepath.Join(drop, "mylist.txt"), []byte("admin\nmiss1\nmiss2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"name":   "drop-folder job",
		"target": target.URL,
		"template": map[string]any{
			"method": "GET",
			"url":    target.URL + "/FUZZ",
		},
		"wordlists": []map[string]any{
			{"keyword": "FUZZ", "name": "mylist.txt", "path": "mylist.txt", "words": []string{}},
		},
		"mode":    "sniper",
		"threads": 4,
		"rules": []map[string]any{
			{"scope": "status", "value": "200", "action": "match"},
		},
	}
	b, _ := json.Marshal(body)
	resp, err := api.Client().Post(api.URL+"/api/hammer/jobs", "application/json", strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("path-only launch refused: %d", resp.StatusCode)
	}
	var launched struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&launched)
	final := waitHammerDone(t, api, launched.ID)
	if final.Job.Status != "done" || final.Job.Total != 3 {
		t.Fatalf("drop-folder job: status=%s total=%d (want done/3)", final.Job.Status, final.Job.Total)
	}
	if final.MatchedCount != 1 {
		t.Fatalf("drop-folder job matched %d (want 1)", final.MatchedCount)
	}

	// a path that escapes the drop folder is refused
	body["wordlists"] = []map[string]any{
		{"keyword": "FUZZ", "name": "evil", "path": "..\\..\\secrets.txt", "words": []string{}},
	}
	b, _ = json.Marshal(body)
	resp2, err := api.Client().Post(api.URL+"/api/hammer/jobs", "application/json", strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode == 201 {
		t.Fatal("traversal path accepted for a wordlist")
	}
}

func TestHammerLaunchMergesAllLists(t *testing.T) {
	target := hammerTarget(t)
	defer target.Close()
	api, _ := hammerAPI(t)

	// two lists bound to one FUZZ position: the engine merges + dedupes, so
	// "run all lists at once" is one honest plan of 3 unique words
	body := map[string]any{
		"name":   "merged lists",
		"target": target.URL,
		"template": map[string]any{
			"method": "GET",
			"url":    target.URL + "/FUZZ",
		},
		"wordlists": []map[string]any{
			{"keyword": "FUZZ", "name": "one.txt", "words": []string{"admin", "miss1"}},
			{"keyword": "FUZZ", "name": "two.txt", "words": []string{"miss1", "miss2"}},
		},
		"mode":    "clusterbomb",
		"threads": 4,
		"rules": []map[string]any{
			{"scope": "status", "value": "200", "action": "match"},
		},
	}
	b, _ := json.Marshal(body)
	resp, err := api.Client().Post(api.URL+"/api/hammer/jobs", "application/json", strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("merged launch: %d", resp.StatusCode)
	}
	var launched struct {
		ID    string `json:"id"`
		Total int    `json:"total"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&launched)
	if launched.Total != 3 {
		t.Fatalf("merged job total=%d (want 3 unique words)", launched.Total)
	}
	final := waitHammerDone(t, api, launched.ID)
	if final.Job.Status != "done" || final.Job.Total != 3 {
		t.Fatalf("merged job: status=%s total=%d", final.Job.Status, final.Job.Total)
	}
	if final.MatchedCount != 1 {
		t.Fatalf("merged job matched=%d (want 1)", final.MatchedCount)
	}
}

func TestHammerResultCursorDrainsWithoutSkipping(t *testing.T) {
	target := hammerTarget(t)
	defer target.Close()
	api, _ := hammerAPI(t)

	id := launchHammer(t, api, target.URL, "", []string{"admin", "miss1", "miss2"})
	final := waitHammerDone(t, api, id)
	if final.TotalCount != 3 {
		t.Fatalf("stored results=%d (want 3)", final.TotalCount)
	}

	// small windows must advertise more + a resumable cursor: the console
	// drains until more=false, so fast runs never lose rows
	resp, err := api.Client().Get(api.URL + "/api/hammer/jobs/" + id + "?limit=2")
	if err != nil {
		t.Fatal(err)
	}
	var page hammerJobResp
	_ = json.NewDecoder(resp.Body).Decode(&page)
	resp.Body.Close()
	if len(page.Results) != 2 || !page.More || page.NextSince == 0 {
		t.Fatalf("page 1: rows=%d more=%v next=%d", len(page.Results), page.More, page.NextSince)
	}
	resp, err = api.Client().Get(fmt.Sprintf("%s/api/hammer/jobs/%s?limit=2&since=%d", api.URL, id, page.NextSince))
	if err != nil {
		t.Fatal(err)
	}
	var rest hammerJobResp
	_ = json.NewDecoder(resp.Body).Decode(&rest)
	resp.Body.Close()
	if len(rest.Results) != 1 || rest.More {
		t.Fatalf("page 2: rows=%d more=%v (want 1/false)", len(rest.Results), rest.More)
	}
}

func TestHammerExportSkipsErrorRows(t *testing.T) {
	// a closed port makes every attempt a transport error: the live feed
	// shows them, the export must not
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://" + l.Addr().String()
	l.Close()

	api, _ := hammerAPI(t)
	body := map[string]any{
		"name":   "dead target",
		"target": dead,
		"template": map[string]any{
			"method": "GET",
			"url":    dead + "/FUZZ",
		},
		"wordlists": []map[string]any{
			{"keyword": "FUZZ", "name": "t", "words": []string{"a", "b"}},
		},
		"mode":    "sniper",
		"threads": 2,
	}
	b, _ := json.Marshal(body)
	resp, err := api.Client().Post(api.URL+"/api/hammer/jobs", "application/json", strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	var launched struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&launched)
	resp.Body.Close()
	final := waitHammerDone(t, api, launched.ID)
	if final.TotalCount != 2 {
		t.Fatalf("error rows stored=%d (want 2)", final.TotalCount)
	}
	exp, err := api.Client().Get(api.URL + "/api/hammer/jobs/" + launched.ID + "/export?format=csv")
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(exp.Body)
	exp.Body.Close()
	lines := strings.Split(strings.TrimSpace(string(bodyBytes)), "\n")
	if len(lines) != 1 {
		t.Fatalf("csv has %d lines (want header only): %q", len(lines), string(bodyBytes))
	}
}

func TestHammerLaunchValidation(t *testing.T) {
	target := hammerTarget(t)
	defer target.Close()
	api, _ := hammerAPI(t)

	// no template URL → 400
	resp, err := api.Client().Post(api.URL+"/api/hammer/jobs", "application/json",
		strings.NewReader(`{"wordlists":[{"keyword":"FUZZ","words":["a"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing template accepted: %d", resp.StatusCode)
	}
	// no wordlist → 400
	resp, err = api.Client().Post(api.URL+"/api/hammer/jobs", "application/json",
		strings.NewReader(fmt.Sprintf(`{"template":{"url":%q}}`, target.URL+"/FUZZ")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing wordlist accepted: %d", resp.StatusCode)
	}
	// absurd clusterbomb → 400 from the plan cap
	big := make([]string, 1500)
	for i := range big {
		big[i] = fmt.Sprintf("w%d", i)
	}
	body := map[string]any{
		"template": map[string]any{"url": target.URL + "/FUZZ"},
		"wordlists": []map[string]any{
			{"keyword": "FUZZ", "words": big},
			{"keyword": "K2", "words": big},
		},
		"mode": "clusterbomb",
	}
	b, _ := json.Marshal(body)
	resp, err = api.Client().Post(api.URL+"/api/hammer/jobs", "application/json", strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("2.25M-combo launch accepted: %d", resp.StatusCode)
	}
}
