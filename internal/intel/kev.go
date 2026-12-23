// Package intel holds opt-in external threat feeds. Everything here is
// OFF by default: the scanner makes no external calls unless the operator
// configures a feed URL. Parsed data is deterministic — no scoring, no AI.
package intel

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// KEV models the CISA Known Exploited Vulnerabilities catalog
// (known_exploited_vulnerabilities.json). Only the fields the console
// surfaces are kept.
type KEV struct {
	CatalogVersion string           `json:"catalogVersion"`
	Count          int              `json:"count"`
	entries        map[string]entry `json:"-"`
}

type entry struct {
	Name        string `json:"cveID"` // the CVE id (CISA's field name)
	DateAdded   string `json:"dateAdded"`
	Ransomware  string `json:"knownRansomwareCampaignUse"`
	Description string `json:"shortDescription"`
}

type kevDoc struct {
	CatalogVersion  string  `json:"catalogVersion"`
	Count           int     `json:"count"`
	Vulnerabilities []entry `json:"vulnerabilities"`
}

// Client is the HTTP client used for feed fetches (package var: tests
// point it at a mock server).
var Client = &http.Client{Timeout: 20 * time.Second}

// FetchKEV downloads and indexes the feed. One request, no telemetry:
// the URL is whatever the operator configured.
func FetchKEV(feedURL string) (*KEV, error) {
	if strings.TrimSpace(feedURL) == "" {
		return nil, fmt.Errorf("intel: empty KEV feed URL")
	}
	resp, err := Client.Get(feedURL)
	if err != nil {
		return nil, fmt.Errorf("intel: kev fetch: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("intel: kev feed returned %d", resp.StatusCode)
	}
	var doc kevDoc
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("intel: kev parse: %w", err)
	}
	k := &KEV{CatalogVersion: doc.CatalogVersion, Count: doc.Count, entries: map[string]entry{}}
	for _, v := range doc.Vulnerabilities {
		if v.Name == "" && v.DateAdded == "" {
			continue
		}
		k.entries[strings.ToUpper(v.Name)] = v
	}
	return k, nil
}

// Lookup reports whether a CVE ID is in the catalog.
func (k *KEV) Lookup(cveID string) (entry, bool) {
	if k == nil {
		return entry{}, false
	}
	e, ok := k.entries[strings.ToUpper(strings.TrimSpace(cveID))]
	return e, ok
}
