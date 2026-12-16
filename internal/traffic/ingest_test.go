package traffic

// Exchange ingest: structured fields rebuild into the same wire-format
// records a proxy capture produces, caps are enforced, and bad URLs are
// skipped without failing the batch.

import (
	"context"
	"encoding/base64"
	"io"
	"strings"
	"testing"
)

func TestImportExchangesRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()

	res, err := ImportExchanges(ctx, st, "task-1", []Exchange{
		{
			Method: "post", URL: "https://app.example.com/api/login",
			Status: 200, DurationMS: 42,
			Request: &Direction{
				Headers: map[string]string{"Content-Type": "application/json"},
				BodyB64: base64.StdEncoding.EncodeToString([]byte(`{"user":"amy"}`)),
			},
			Response: &Direction{
				Headers: map[string]string{"Content-Type": "application/json", "Set-Cookie": "sid=abc"},
				BodyB64: base64.StdEncoding.EncodeToString([]byte(`{"ok":true}`)),
			},
		},
		{Method: "GET", URL: "chrome-extension://abc/popup.html"}, // unreplayable: skipped
		{URL: "notaurl"}, // skipped
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Imported != 1 || res.Skipped != 2 || len(res.Errors) != 2 {
		t.Fatalf("import result: %+v", res)
	}

	rows, err := st.List(ctx, "task-1", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("list: %v %d", err, len(rows))
	}
	row := rows[0]
	if row.Method != "POST" || row.URL != "https://app.example.com/api/login" || row.Status != 200 {
		t.Fatalf("record: %+v", row)
	}
	rec, rawReq, rawResp, err := st.Get(ctx, row.ID)
	if err != nil {
		t.Fatal(err)
	}
	req, err := ParseRequest(rawReq)
	if err != nil {
		t.Fatalf("request wire: %v", err)
	}
	body, rerr := io.ReadAll(req.Body)
	if rerr != nil || string(body) != `{"user":"amy"}` {
		t.Fatalf("request body: %q %v", body, rerr)
	}
	if req.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("request headers: %+v", req.Header)
	}
	decoded, _, err := ResponseBody(rawResp)
	if err != nil || !strings.Contains(string(decoded), `"ok":true`) {
		t.Fatalf("response body: %q %v", decoded, err)
	}
	if rec.DurationMS != 42 {
		t.Fatalf("duration: %+v", rec)
	}
	_ = rec
}

func TestImportExchangesCaps(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()

	// Batch cap.
	big := make([]Exchange, maxIngestBatch+1)
	if _, err := ImportExchanges(ctx, st, "", big); err == nil {
		t.Fatal("over-cap batch must be refused")
	}
	// Empty batch.
	if _, err := ImportExchanges(ctx, st, "", nil); err == nil {
		t.Fatal("empty batch must be refused")
	}
	// Body cap.
	oversized := base64.StdEncoding.EncodeToString(make([]byte, maxIngestBody+1))
	res, err := ImportExchanges(ctx, st, "", []Exchange{{
		Method: "GET", URL: "https://app.example.com/",
		Response: &Direction{BodyB64: oversized},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Imported != 0 || res.Skipped != 1 {
		t.Fatalf("oversized body handling: %+v", res)
	}
}
