package vuln

// v4 F1: cache_poisoning + api_bola_deep tests.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func TestCachePoisoningUnkeyedHeader(t *testing.T) {
	var poisoned atomic.Value // the poisoned body the cache "stored"
	poisoned.Store("")

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		xff := r.Header.Get("X-Forwarded-Host")
		cb := r.URL.Query().Get("zqcb")
		if xfh := xfhOf(xff); xfh != "" {
			// the app reflects the forwarded host into asset URLs, and the
			// cache "stores" the response keyed on the busted URL
			body := `<html><script src="http://` + xfh + `/analytics.js"></script></html>`
			poisoned.Store(body)
			_, _ = w.Write([]byte(body))
			return
		}
		// clean fetch: the cache serves the poisoned copy when one exists
		if cb != "" {
			if body, ok := poisoned.Load().(string); ok && body != "" {
				_, _ = w.Write([]byte(body))
				return
			}
		}
		_, _ = w.Write([]byte(`<html><script src="/analytics.js"></script></html>`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (CachePoisoning{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range rec.all() {
		if strings.HasPrefix(kindOf(f), "cache-poisoning:") {
			found = true
			if f.Verdict != core.VerdictVulnerable {
				t.Fatalf("verdict = %v, want vulnerable (three-fetch proof)", f.Verdict)
			}
		}
	}
	if !found {
		t.Fatalf("cache-poisoning finding missing, got %d findings", len(rec.all()))
	}
}

// xfhOf returns the host when the header value looks like a poisoning
// attempt (carries the canary prefix), else "".
func xfhOf(v string) string {
	if strings.HasPrefix(v, "zqpoison-") {
		return v
	}
	return ""
}

func TestCachePoisoningNotReflectedClean(t *testing.T) {
	// hardened: the app ignores forwarded headers entirely
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><script src="/analytics.js"></script></html>`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (CachePoisoning{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	for _, f := range rec.all() {
		if strings.HasPrefix(kindOf(f), "cache-poisoning:") {
			t.Fatal("no reflection - poisoning must not fire")
		}
	}
}

func TestAPIBolaDeepCollectionSwap(t *testing.T) {
	// the vulnerable API: collection is auth-gated (Cookie), the item route is NOT
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authed := r.Header.Get("Cookie") != ""
		switch {
		case r.URL.Path == "/api/v1/orders" && authed:
			_, _ = w.Write([]byte(`{"orders":[{"id":"1001","total":42},{"id":"1002","total":10}]}`))
		case r.URL.Path == "/api/v1/orders":
			w.WriteHeader(401)
		case strings.HasPrefix(r.URL.Path, "/api/v1/orders/"):
			// THE BUG: item route never checks the caller
			id := strings.TrimPrefix(r.URL.Path, "/api/v1/orders/")
			_, _ = w.Write([]byte(fmt.Sprintf(`{"id":%q,"total":42,"customer":"someone-else"}`, id)))
		default:
			_, _ = w.Write([]byte(`<html>ok</html>`))
		}
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Settings.AuthEnabled = true
	mc.Settings.AuthCookie = "sid=roleA"
	seedParam(mc, ts.URL+"/api/v1/orders", "id")
	if err := (APIBolaDeep{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range rec.all() {
		if kindOf(f) == "api-bola" {
			found = true
			if f.Verdict != core.VerdictVulnerable {
				t.Fatalf("verdict = %v, want vulnerable", f.Verdict)
			}
		}
	}
	if !found {
		t.Fatalf("api-bola finding missing, got %d findings", len(rec.all()))
	}
}

func TestAPIBolaDeepItemGatedClean(t *testing.T) {
	// hardened: the item route ALSO requires the session (Cookie)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") == "" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == "/api/v1/orders" {
			_, _ = w.Write([]byte(`{"orders":[{"id":"1001"}]}`))
			return
		}
		_, _ = w.Write([]byte(fmt.Sprintf(`{"id":%q}`, strings.TrimPrefix(r.URL.Path, "/api/v1/orders/"))))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Settings.AuthEnabled = true
	mc.Settings.AuthCookie = "sid=roleA"
	seedParam(mc, ts.URL+"/api/v1/orders", "id")
	if err := (APIBolaDeep{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	for _, f := range rec.all() {
		if kindOf(f) == "api-bola" {
			t.Fatal("item route gated - BOLA must not fire")
		}
	}
}
