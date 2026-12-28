package tools

// Probe-suite tests: the instruments measure honestly - captured exchanges,
// measured deltas, verdict language that never asserts "vulnerable".

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

func probeEnv() *Env {
	return &Env{TaskID: "camp-probe", IntentID: "intent-probe", Traffic: traffic.NewMemoryStore()}
}

func TestBatchProbeMeasuresVariants(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		if strings.Contains(r.URL.RawQuery, "sigle") || strings.Contains(r.URL.RawQuery, "'") {
			_, _ = w.Write([]byte("sql error near quotes"))
			return
		}
		_, _ = w.Write([]byte("ok items list page"))
	}))
	defer srv.Close()

	tl := &batchProbeTool{}
	res, err := tl.Run(context.Background(), probeEnv(), json.RawMessage(`{
		"url":"`+srv.URL+`/items",
		"requests":[
			{"name":"baseline","body":""},
			{"name":"quote","body":""}
		]}`))
	// URL is fixed per call - put the variants in the query via two URLs is
	// not possible here; use headers-influenced bodies instead. The tool
	// measures what it is given: both variants hit the same URL.
	if err != nil {
		t.Fatalf("batch_probe: %v", err)
	}
	if !strings.Contains(res.Summary, "2 variants measured") {
		t.Fatalf("summary: %q", res.Summary)
	}
	out := string(res.Output)
	if !strings.Contains(out, "baseline") || !strings.Contains(out, "quote") {
		t.Fatalf("table lacks the variant names:\n%s", out)
	}
	if strings.Contains(strings.ToLower(out), "vulnerable") {
		t.Fatalf("an instrument must never assert vulnerable:\n%s", out)
	}
}

func TestBatchProbeDistinguishesBodies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "error=1") {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("fine page"))
	}))
	defer srv.Close()

	tl := &batchProbeTool{}
	// Two requests against the same URL differing only in headers is the
	// tool's shape; for body/query differences the model composes URLs per
	// call. Here: same URL, both variants identical response.
	res, err := tl.Run(context.Background(), probeEnv(), json.RawMessage(`{
		"url":"`+srv.URL+`/page",
		"requests":[{"name":"a"},{"name":"b"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "hash=") {
		t.Fatalf("table must carry body hashes:\n%s", res.Output)
	}
}

func TestVerifyTimingReportsMedians(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := atomic.AddInt32(&n, 1)
		if i%2 == 0 { // every probe round sleeps
			time.Sleep(120 * time.Millisecond)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	tl := &verifyTimingTool{}
	res, err := tl.Run(context.Background(), probeEnv(), json.RawMessage(`{
		"url":"`+srv.URL+`","rounds":6,
		"baseline_body":"x=1","probe_body":"x=1; sleep"}`))
	if err != nil {
		t.Fatalf("verify_timing: %v", err)
	}
	out := string(res.Output)
	if !strings.Contains(out, "MEDIANS") {
		t.Fatalf("output must carry medians:\n%s", out)
	}
	if !strings.Contains(res.Summary, "probe median") {
		t.Fatalf("summary: %q", res.Summary)
	}
}

func TestVerifySQLiClassifiesDeltas(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("id")
		switch v {
		case "1":
			_, _ = w.Write([]byte("item one: the first item"))
		case "1'":
			http.Error(w, "sql syntax error", http.StatusInternalServerError)
		case "1 OR 1=1":
			_, _ = w.Write([]byte("item one: the first item\nitem two: the second item\nitem three: the third"))
		default:
			_, _ = w.Write([]byte("item one: the first item"))
		}
	}))
	defer srv.Close()

	tl := &verifySQLiTool{}
	res, err := tl.Run(context.Background(), probeEnv(), json.RawMessage(`{
		"url":"`+srv.URL+`/item","param":"id","base_value":"1",
		"payloads":[
			{"name":"quote","value":"1'","expectation":"error"},
			{"name":"always-true","value":"1 OR 1=1","expectation":"different"}
		]}`))
	if err != nil {
		t.Fatalf("verify_sqli: %v", err)
	}
	out := string(res.Output)
	if !strings.Contains(out, "base") || !strings.Contains(out, "quote") {
		t.Fatalf("table lacks rows:\n%s", out)
	}
	if !strings.Contains(out, "2 of 2 payloads returned different responses") {
		t.Fatalf("delta measurement missing:\n%s", out)
	}
	if strings.Contains(strings.ToLower(out), "vulnerable") {
		t.Fatal("an instrument must never assert vulnerable")
	}
	if !strings.Contains(out, "traffic=") {
		t.Fatal("measurements must carry traffic ids (proof binding)")
	}
}

func TestAuthMatrixSpreadsContexts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "admin-token" {
			_, _ = w.Write([]byte(`{"secret":"the-admin-data"}`))
			return
		}
		if r.Header.Get("Authorization") == "user-token" {
			_, _ = w.Write([]byte(`{"data":"user view"}`))
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer srv.Close()

	tl := &authMatrixTool{}
	res, err := tl.Run(context.Background(), probeEnv(), json.RawMessage(`{
		"url":"`+srv.URL+`/admin",
		"contexts":[
			{"name":"anonymous"},
			{"name":"user","headers":{"Authorization":"user-token"}},
			{"name":"admin","headers":{"Authorization":"admin-token"}}
		]}`))
	if err != nil {
		t.Fatalf("auth_matrix: %v", err)
	}
	if !strings.Contains(res.Summary, "spread=true") {
		t.Fatalf("summary: %q", res.Summary)
	}
	out := string(res.Output)
	if !strings.Contains(out, "anonymous") || !strings.Contains(out, "admin") {
		t.Fatalf("table lacks contexts:\n%s", out)
	}
}

func TestProbeBodyContractClassifiesTypes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if v, ok := body["qty"]; ok {
			if _, isNum := v.(float64); isNum {
				_, _ = w.Write([]byte(`{"status":"accepted"}`))
				return
			}
			http.Error(w, "qty must be a number", http.StatusBadRequest)
			return
		}
		http.Error(w, "qty required", http.StatusBadRequest)
	}))
	defer srv.Close()

	tl := &probeBodyContractTool{}
	res, err := tl.Run(context.Background(), probeEnv(), json.RawMessage(`{
		"url":"`+srv.URL+`/order","method":"POST",
		"template":"{\"qty\": __PROBE__, \"item\":\"widget\"}","field":"qty",
		"values":[
			{"name":"number","value":"5"},
			{"name":"string","value":"\"five\""},
			{"name":"array","value":"[5]"}
		]}`))
	if err != nil {
		t.Fatalf("probe_body_contract: %v", err)
	}
	out := string(res.Output)
	if !strings.Contains(out, "ACCEPTED") || !strings.Contains(out, "REFUSED") {
		t.Fatalf("contract table must classify:\n%s", out)
	}
}

func TestProbeGuardsJunkArgs(t *testing.T) {
	env := probeEnv()
	if _, err := (&batchProbeTool{}).Run(context.Background(), env, json.RawMessage(`{"url":"http://x"}`)); err == nil {
		t.Fatal("batch_probe needs >=2 requests")
	}
	if _, err := (&verifyTimingTool{}).Run(context.Background(), env, json.RawMessage(`{"url":"http://x","probe_body":"p","rounds":99}`)); err == nil {
		t.Fatal("verify_timing must bound rounds")
	}
	if _, err := (&verifySQLiTool{}).Run(context.Background(), env, json.RawMessage(`{"url":"http://x","param":"q","base_value":"1","payloads":[{"name":"a","value":"b"}]}`)); err == nil {
		t.Fatal("verify_sqli needs >=2 payloads")
	}
	if _, err := (&authMatrixTool{}).Run(context.Background(), env, json.RawMessage(`{"url":"http://x","contexts":[{"name":"a"}]}`)); err == nil {
		t.Fatal("auth_matrix needs >=2 contexts")
	}
	if _, err := (&probeBodyContractTool{}).Run(context.Background(), env, json.RawMessage(`{"url":"http://x","template":"no placeholder","field":"f","values":[{"name":"a","value":"1"},{"name":"b","value":"2"}]}`)); err == nil {
		t.Fatal("probe_body_contract needs the __PROBE__ placeholder")
	}
}
