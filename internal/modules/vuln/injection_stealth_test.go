package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// TestInjectionParamPollution verifies --param-pollution sends the parameter
// twice (benign + payload) and still detects the error-based finding.
func TestInjectionParamPollution(t *testing.T) {
	var mu sync.Mutex
	var sawDuplicate bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ids := r.URL.Query()["id"]
		mu.Lock()
		if len(ids) == 2 {
			sawDuplicate = true
		}
		mu.Unlock()
		if len(ids) >= 1 && strings.Contains(ids[len(ids)-1], "'") {
			_, _ = w.Write([]byte("<html>Warning: mysql_fetch_array() expects</html>"))
			return
		}
		_, _ = w.Write([]byte("<html>shop</html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Settings.ParamPollution = true
	seedParam(mc, ts.URL+"/item", "id")
	if err := (Injection{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	dup := sawDuplicate
	mu.Unlock()
	if !dup {
		t.Fatal("param-pollution should send the parameter twice")
	}
	if got := rec.all(); len(got) == 0 {
		t.Fatal("expected an SQLi finding through the HPP probe")
	}
}

// TestInjectionPayloadEncoding verifies --payload-encoding sends the payload
// percent-encoded on the wire while the server still decodes it (finding holds).
func TestInjectionPayloadEncoding(t *testing.T) {
	var mu sync.Mutex
	var sawEncoded bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.RawQuery
		mu.Lock()
		if strings.Contains(raw, "%27") {
			sawEncoded = true
		}
		mu.Unlock()
		if strings.Contains(strings.ToLower(r.URL.Query().Get("id")), "'") {
			_, _ = w.Write([]byte("<html>Warning: mysql_fetch_array() expects</html>"))
			return
		}
		_, _ = w.Write([]byte("<html>shop</html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Settings.PayloadEncoding = core.EncURL
	seedParam(mc, ts.URL+"/item", "id")
	if err := (Injection{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	enc := sawEncoded
	mu.Unlock()
	if !enc {
		t.Fatal("payload-encoding=url should send %27 on the wire")
	}
	if got := rec.all(); len(got) == 0 {
		t.Fatal("expected the finding to survive payload encoding")
	}
}
