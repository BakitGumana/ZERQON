package recon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestWaybackScopeFilter pins the audit H-3 recon-side fix: CDX rows that
// are off-scope or plain http must never reach Shared.Pages (they are
// browser navigation targets for dom_xss/browser).
func TestWaybackScopeFilter(t *testing.T) {
	rows := [][]string{
		{"original", "capture"},               // header row
		{"https://t.example/admin", "x"},      // in-scope https
		{"http://t.example/old-page", "x"},    // in-scope host, plain http → filtered
		{"https://evil-t.example/other", "x"}, // off-scope host → filtered
	}
	cdxJSON, _ := json.Marshal(rows)

	// stand in for web.archive.org
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(cdxJSON)
	}))
	defer archive.Close()

	// swap the third-party client AND point the CDX URL at the mock
	origClient := thirdPartyClient
	thirdPartyClient = archive.Client()
	origBase := waybackCdxBase
	waybackCdxBase = archive.URL + "/cdx"
	defer func() {
		thirdPartyClient = origClient
		waybackCdxBase = origBase
	}()

	mc, _ := testHarness(t, "https://t.example")
	if err := (Wayback{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}

	pages := mc.Shared.Pages()
	for _, page := range pages {
		if strings.HasPrefix(strings.ToLower(page), "http://") {
			t.Errorf("plain-http CDX row reached Shared.Pages: %q", page)
		}
		if strings.Contains(page, "evil-t.example") {
			t.Errorf("off-scope CDX row reached Shared.Pages: %q", page)
		}
	}
	found := false
	for _, page := range pages {
		if page == "https://t.example/admin" {
			found = true
		}
	}
	if !found {
		t.Errorf("in-scope https CDX row should be recorded; pages: %v", pages)
	}
}
