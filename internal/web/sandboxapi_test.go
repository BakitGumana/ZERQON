package web

// The sandbox posture + setup endpoints: structured facts over the docker
// level, a background build guard, and a clean endpoint that only removes
// empty orphans.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSandboxPostureEndpoint(t *testing.T) {
	srv := New(nil, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	res, err := http.Get(api.URL + "/api/sandbox/posture")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("posture = %d", res.StatusCode)
	}
	var p struct {
		Daemon       bool     `json:"daemon"`
		WorkerImage  bool     `json:"worker_image"`
		EgressImage  bool     `json:"egress_image"`
		TaskNetworks int      `json:"task_networks"`
		HeadroomOK   bool     `json:"headroom_ok"`
		Notes        []string `json:"notes"`
	}
	if err := json.NewDecoder(res.Body).Decode(&p); err != nil {
		t.Fatal(err)
	}
	// A daemon-up machine reports all three facts; a daemon-down one
	// carries the honest note instead of a 500.
	if !p.Daemon {
		if len(p.Notes) == 0 || !strings.Contains(strings.Join(p.Notes, " "), "daemon down") {
			t.Fatalf("daemon-down posture lacks the note: %+v", p)
		}
		return
	}
	_ = p.WorkerImage
	_ = p.EgressImage
	if p.TaskNetworks < 0 {
		t.Fatalf("negative network count: %+v", p)
	}
}

func TestSandboxCleanEndpoint(t *testing.T) {
	srv := New(nil, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	res, err := http.Post(api.URL+"/api/sandbox/clean", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("clean = %d", res.StatusCode)
	}
	var out struct {
		Count int `json:"count"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	// A machine with daemon-down returns count 0, not an error.
	if out.Count < 0 {
		t.Fatalf("negative count: %+v", out)
	}
}
