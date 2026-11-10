package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// TestInjectionFormPost verifies POST forms discovered by the crawler are
// probed with a urlencoded body and produce findings.
func TestInjectionFormPost(t *testing.T) {
	var mu sync.Mutex
	var sawPost bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			_, _ = w.Write([]byte("<html>login page</html>"))
			return
		}
		mu.Lock()
		sawPost = true
		mu.Unlock()
		if err := r.ParseForm(); err != nil {
			return
		}
		if strings.Contains(strings.ToLower(r.FormValue("user")), "'") {
			_, _ = w.Write([]byte("<html>You have an error in your SQL syntax near ''</html>"))
			return
		}
		_, _ = w.Write([]byte("<html>wrong password</html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Settings.Target = ts.URL
	mc.Shared.AddForm(ts.URL+"/login", "user", "pass")
	if err := (Injection{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	post := sawPost
	mu.Unlock()
	if !post {
		t.Fatal("form probe should have POSTed")
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected an SQLi finding via the POST form")
	}
}
