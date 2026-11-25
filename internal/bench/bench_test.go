package bench

// v4 C2 (H-01/H-13): the bench scores the REAL pipeline against labeled
// ground truth. The test target plants one finding (exposed .env with
// unique content) and one negative (a clean path that must stay silent).

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBenchScoresPlantedCase(t *testing.T) {
	secret := "DB_PASSWORD=ZqBenchSecret_7f3a9c2e1b"
	var mux *http.ServeMux = nil
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mux != nil {
			mux.ServeHTTP(w, r)
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<html>placeholder</html>"))
	}))
	defer srv.Close()

	m := http.NewServeMux()
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<html><body>Homepage with a link to <a href=\"/.env\">config</a></body></html>"))
	})
	m.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(secret))
	})
	m.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<html><body>Homepage with a link to <a href=\"/.env\">config</a></body></html>"))
	})
	mux = m

	c := Case{
		Name:   "bench-selftest",
		Target: srv.URL,
		Mode:   "safe",
		Planted: []Planted{
			{Class: "env-file", Path: "/.env", Verdict: "vulnerable", Note: "planted .env"},
			{Path: "/clean", Negative: true, Note: "clean path must stay silent"},
		},
	}

	rep, err := RunCase(context.Background(), c, false, 120*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Classes) != 1 {
		t.Fatalf("classes = %d, want 1 (exposed)", len(rep.Classes))
	}
	cls := rep.Classes[0]
	if cls.Recalled != 1 || cls.Positive != 1 {
		t.Fatalf("exposed recall %d/%d, want 1/1 (missed: %+v)", cls.Recalled, cls.Positive, cls.Missed)
	}
	if rep.Recall != 1.0 {
		t.Fatalf("overall recall = %.2f, want 1.0", rep.Recall)
	}
	if len(rep.FN) != 0 {
		t.Fatalf("FN work order must be empty, got %+v", rep.FN)
	}
	// the negative path must not have fired anything at /clean
	for _, fp := range rep.FPFindings {
		if strings.Contains(fp["asset"], "/clean") {
			t.Fatalf("negative path fired: %+v", fp)
		}
	}
	if rep.Kills == nil {
		t.Fatal("kill counters must be present (FN attribution)")
	}
}
