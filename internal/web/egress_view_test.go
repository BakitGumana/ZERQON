package web

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/BakitGumana/zerqon/internal/egress"
	"github.com/google/uuid"
)

// The console shows refusals from both writers, newest first, and shows the
// in-process ones even when the sandbox proxy never wrote a file.
func TestEgressViewMergesHostRefusals(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "")
	t.Chdir(t.TempDir())
	id := uuid.NewString()
	path := filepath.Join("data", "sandbox", "audit", id, "egress.jsonl")
	view := func() egressView {
		t.Helper()
		r := httptest.NewRequest("GET", "/", nil)
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		(&Server{}).v2TaskEgress(w, r)
		var v egressView
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || w.Code != 200 {
			t.Fatalf("%d %v %s", w.Code, err, w.Body)
		}
		return v
	}
	egress.HostDenyLog(path)("internal.test", "80", errors.New("private"))
	if v := view(); v.Denied != 1 || v.Entries[0].Host != "internal.test" {
		t.Fatalf("host refusals only: %+v", v)
	}
	old := `{"ts":"2020-01-01T00:00:00Z","kind":"deny","host":"older.test"}` + "\n"
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := view(); v.Denied != 2 || v.Entries[0].Host != "internal.test" || v.Entries[1].Host != "older.test" {
		t.Fatalf("merged view: %+v", v)
	}
}
