package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/traffic"
)

// seedAged stores one exchange per age and binds "proof" to evidence.
func seedAged(t *testing.T, ev *evidence.MemoryStore, tf *traffic.MemoryStore) {
	t.Helper()
	ctx := context.Background()
	for id, age := range map[string]time.Duration{
		"fresh": time.Minute, "days3": 72 * time.Hour, "days40": 960 * time.Hour, "proof": 960 * time.Hour,
	} {
		rec := &traffic.Record{ID: id, TaskID: "t", Method: "GET", URL: "https://a.example/" + id, StartedAt: time.Now().UTC().Add(-age)}
		if err := tf.Put(ctx, rec, []byte("q"), []byte("r")); err != nil {
			t.Fatal(err)
		}
	}
	if err := ev.AddEvidence(ctx, &evidence.Evidence{FindingID: "f", TrafficID: "proof"}); err != nil {
		t.Fatal(err)
	}
}

func remaining(t *testing.T, srv *Server) string {
	t.Helper()
	var rows []traffic.Record
	if code := v2List(t, srv, "/api/v2/traffic", &rows); code != http.StatusOK {
		t.Fatalf("list = %d", code)
	}
	have := map[string]bool{}
	for _, r := range rows {
		have[r.ID] = true
	}
	var out []string
	for _, id := range []string{"fresh", "days3", "days40", "proof"} {
		if have[id] {
			out = append(out, id)
		}
	}
	return strings.Join(out, " ")
}

func TestTrafficPruneByChosenAge(t *testing.T) {
	t.Setenv("ZERQON_TRAFFIC_RETENTION_DAYS", "")
	for _, c := range []struct {
		days int
		want string
	}{
		{30, "fresh days3 proof"},
		{1, "fresh proof"},
		{0, "proof"}, // everything, except what proves a finding
	} {
		srv, _, ev, tf := newV2Server(t)
		seedAged(t, ev, tf)
		res, out := v2Request(t, srv, http.MethodPost, "/api/v2/traffic/prune", map[string]any{"older_than_days": c.days})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("days=%d: status %d %v", c.days, res.StatusCode, out)
		}
		if got := remaining(t, srv); got != c.want {
			t.Errorf("days=%d: remaining %q, want %q", c.days, got, c.want)
		}
	}
}

func TestTrafficPruneRefusals(t *testing.T) {
	t.Setenv("ZERQON_TRAFFIC_RETENTION_DAYS", "")
	const all = "fresh days3 days40 proof"
	post := func(srv *Server, body string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v2/traffic/prune", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		srv.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	srv, _, ev, tf := newV2Server(t)
	seedAged(t, ev, tf)
	for body, want := range map[string]int{
		"":                           http.StatusConflict, // no age and no retention configured
		`{}`:                         http.StatusConflict,
		`{"older_than_days":-1}`:     http.StatusBadRequest,
		`{"older_than_days":"x"}`:    http.StatusBadRequest,
		`{"older_than_days":999999}`: http.StatusBadRequest,
	} {
		if got := post(srv, body); got != want {
			t.Errorf("body %q = %d, want %d", body, got, want)
		}
	}

	// "everything" waits for the running campaign; an age does not
	jobs := srv.v2RunState()
	srv.analysisMu.Lock()
	jobs["t"] = &v2RunJob{State: "running"}
	srv.analysisMu.Unlock()
	if got := post(srv, `{"older_than_days":0}`); got != http.StatusConflict {
		t.Errorf("everything during a run = %d, want 409", got)
	}
	if got := remaining(t, srv); got != all {
		t.Errorf("a refused request deleted traffic: %q left", got)
	}
	if got := post(srv, `{"older_than_days":30}`); got != http.StatusOK {
		t.Errorf("30 days during a run = %d, want 200", got)
	}

	// no evidence store: nothing can be protected, so nothing is deleted
	srv.V2.Evidence = nil
	if got := post(srv, `{"older_than_days":1}`); got != http.StatusServiceUnavailable {
		t.Errorf("without evidence = %d, want 503", got)
	}
}
