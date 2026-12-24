package scraper

// Exported single-page fetch (phase 6a-2): the AI crawl agent picks which
// URL to fetch next; this is how that fetch becomes a first-class scrape
// page - the same extract/classify pipeline Stage A uses, one URL at a time.

import (
	"context"
	"net/url"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/httpclient"
)

// FetchDigest fetches one URL through the given client and returns its
// standard digest (no HTML stored here - the caller decides).
func FetchDigest(ctx context.Context, client *httpclient.Client, rawURL string, headers ...map[string]string) (*Page, error) {
	var hdrs map[string]string
	if len(headers) > 0 {
		hdrs = headers[0]
	}
	probe, err := client.Get(ctx, rawURL, hdrs)
	if err != nil {
		return nil, err
	}
	body := []byte(probe.Body)
	u, uerr := url.Parse(rawURL)
	if uerr != nil {
		return nil, uerr
	}
	page := extractPage(body, u)
	page.Code = probe.Status
	page.Kind = classifyPage(probe.Status, probe.Headers.Get("Content-Type"), body, page)
	page.FetchedAt = time.Now()
	return page, nil
}
