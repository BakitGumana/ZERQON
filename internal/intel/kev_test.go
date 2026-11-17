package intel

// KEV enrichment test (Session 4): the feed parser indexes the CISA
// schema deterministically and lookups are case-insensitive; a disabled
// (empty) feed URL never fetches anything.

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchKEVAndLookup(t *testing.T) {
	doc := `{
	  "title": "CISA Catalog of Known Exploited Vulnerabilities",
	  "catalogVersion": "2026-01-01-0000",
	  "count": 2,
	  "vulnerabilities": [
	    {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-11", "knownRansomwareCampaignUse": "Known",
	     "shortDescription": "Log4Shell"},
	    {"cveID": "CVE-2019-11043", "dateAdded": "2021-11-03", "knownRansomwareCampaignUse": "Unknown"}
	  ]
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(doc))
	}))
	defer srv.Close()

	k, err := FetchKEV(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if k.CatalogVersion != "2026-01-01-0000" || k.Count != 2 {
		t.Errorf("catalog metadata wrong: %+v", k)
	}
	if e, ok := k.Lookup("cve-2021-44228"); !ok || e.DateAdded != "2021-12-11" {
		t.Errorf("lookup failed (case-insensitive): %+v ok=%v", e, ok)
	}
	if _, ok := k.Lookup("CVE-0000-0000"); ok {
		t.Error("unknown CVE must not match")
	}
	// nil feed is lookup-safe
	var nilFeed *KEV
	if _, ok := nilFeed.Lookup("CVE-2021-44228"); ok {
		t.Error("nil feed must not match")
	}
}

func TestFetchKEVDisabled(t *testing.T) {
	if _, err := FetchKEV(""); err == nil {
		t.Error("empty feed URL must error, never fetch")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("no request must be made for an empty feed URL")
	}))
	defer srv.Close()
}
