package traffic

// D1/D2: HAR import round-trip and the retention prune (bound-evidence
// protection is exercised through the keep func; the evidence-side set has
// its own test).

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

const testHAR = `{"log":{"version":"1.2","creator":{"name":"devtools","version":"1"},"entries":[
 {"startedDateTime":"2026-12-12T10:00:00Z","time":120,
  "request":{"method":"GET","url":"https://t.example/api/me","httpVersion":"HTTP/1.1",
             "headers":[{"name":"Host","value":"t.example"},{"name":"Authorization","value":"Bearer abc"}],
             "queryString":[],"headersSize":0,"bodySize":0},
  "response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1",
              "headers":[{"name":"Content-Type","value":"application/json"}],
              "headersSize":0,"bodySize":21,
              "content":{"size":21,"mimeType":"application/json","text":"{\"role\":\"admin\"}"}}},
 {"startedDateTime":"2026-12-12T10:00:05Z","time":50,
  "request":{"method":"POST","url":"https://t.example/api/login","httpVersion":"HTTP/1.1",
             "headers":[{"name":"Host","value":"t.example"}],"queryString":[],"headersSize":0,"bodySize":0,
             "postData":{"mimeType":"application/json","text":"{\"user\":\"u\",\"pass\":\"p\"}"}},
  "response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],
              "headersSize":0,"bodySize":4,
              "content":{"size":4,"mimeType":"application/octet-stream",
                         "text":"AAECAw==","encoding":"base64"}}},
 {"startedDateTime":"2026-12-12T10:00:06Z","time":1,
  "request":{"method":"","url":""},"response":{"status":0}}
]}}`

func TestImportHAR(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	res, err := ImportHAR(ctx, st, "task-1", []byte(testHAR))
	if err != nil {
		t.Fatal(err)
	}
	if res.Imported != 2 || res.Skipped != 1 {
		t.Fatalf("imported=%d skipped=%d (errors=%v)", res.Imported, res.Skipped, res.Errors)
	}

	// GET entry: absolute-form request line + Host + auth header + JSON body.
	_, rawReq, rawResp, err := st.Get(ctx, importedID(t, st, "GET"))
	if err != nil {
		t.Fatal(err)
	}
	req := string(rawReq)
	for _, want := range []string{
		"GET https://t.example/api/me HTTP/1.1",
		"Host: t.example",
		"Authorization: Bearer abc",
	} {
		if !strings.Contains(req, want) {
			t.Fatalf("request wire missing %q:\n%s", want, req)
		}
	}
	if strings.Count(req, "Host: t.example") != 1 {
		t.Fatalf("duplicate Host header:\n%s", req)
	}

	// POST entry: body + content-type + content-length.
	_, req2, _, err := st.Get(ctx, importedID(t, st, "POST"))
	if err != nil {
		t.Fatal(err)
	}
	req2s := string(req2)
	for _, want := range []string{
		"POST https://t.example/api/login HTTP/1.1",
		"Content-Type: application/json",
		`{"user":"u","pass":"p"}`,
	} {
		if !strings.Contains(req2s, want) {
			t.Fatalf("POST wire missing %q:\n%s", want, req2s)
		}
	}

	// base64 response body decoded to raw bytes.
	_, _, rawResp2, err := st.Get(ctx, importedID(t, st, "POST"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawResp2), string([]byte{0, 1, 2, 3})) {
		t.Fatalf("base64 body not decoded: %q", rawResp2)
	}
	_ = rawResp
}

// importedID finds an imported record by method (ids are assigned on Put).
func importedID(t *testing.T, st *MemoryStore, method string) string {
	t.Helper()
	recs, err := st.Query(context.Background(), QueryFilter{Method: method})
	if err != nil || len(recs) != 1 {
		t.Fatalf("%s query: %v (%d)", method, err, len(recs))
	}
	return recs[0].ID
}

func TestImportRoundTripFromExport(t *testing.T) {
	ctx := context.Background()
	src := NewMemoryStore()
	if err := src.Put(ctx, &Record{ID: "x1", TaskID: "task-rt", Method: "GET", URL: "https://t.example/a", Status: 200},
		[]byte("GET https://t.example/a HTTP/1.1\r\nHost: t.example\r\n\r\n"),
		[]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello")); err != nil {
		t.Fatal(err)
	}
	doc, err := HAR(ctx, src, "task-rt", 50)
	if err != nil {
		t.Fatal(err)
	}
	dst := NewMemoryStore()
	res, err := ImportHAR(ctx, dst, "task-rt", doc)
	if err != nil {
		t.Fatal(err)
	}
	if res.Imported != 1 {
		t.Fatalf("round-trip imported %d, want 1", res.Imported)
	}
	rec, rawReq, _, err := dst.Get(ctx, recID(t, dst))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Method != "GET" || rec.URL != "https://t.example/a" || rec.Status != 200 {
		t.Fatalf("round-trip record: %+v", rec)
	}
	if !strings.Contains(string(rawReq), "GET https://t.example/a HTTP/1.1") {
		t.Fatalf("round-trip request: %q", rawReq)
	}
}

func recID(t *testing.T, st *MemoryStore) string {
	t.Helper()
	recs, _ := st.Query(context.Background(), QueryFilter{})
	if len(recs) != 1 {
		t.Fatalf("query: %d records", len(recs))
	}
	return recs[0].ID
}

func TestImportHARCap(t *testing.T) {
	st := NewMemoryStore()
	big := `{"log":{"entries":[]}}` + strings.Repeat(" ", maxHARImport+1)
	if _, err := ImportHAR(context.Background(), st, "", []byte(big)); err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("cap not enforced: %v", err)
	}
}

func TestMemoryPruneRespectsKeep(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	old := time.Now().UTC().Add(-48 * time.Hour)
	recent := time.Now().UTC().Add(-time.Hour)
	for _, tc := range []struct {
		id string
		at time.Time
	}{
		{"old-bound", old},
		{"old-free", old},
		{"recent", recent},
	} {
		if err := st.Put(ctx, &Record{ID: tc.id, Method: "GET", URL: "https://t.example/" + tc.id, StartedAt: tc.at}, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	removed, err := st.Prune(ctx, time.Now().UTC().Add(-24*time.Hour), func(id string) bool {
		return id == "old-bound" // the evidence-protected one
	})
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("removed %d, want 1 (only old-free)", removed)
	}
	if _, _, _, err := st.Get(ctx, "old-bound"); err != nil {
		t.Fatal("protected record was pruned")
	}
	if _, _, _, err := st.Get(ctx, "old-free"); err != ErrNotFound {
		t.Fatal("unprotected old record survived")
	}
	if _, _, _, err := st.Get(ctx, "recent"); err != nil {
		t.Fatal("recent record was pruned")
	}
}

var _ = base64.StdEncoding // referenced by the import path under test
