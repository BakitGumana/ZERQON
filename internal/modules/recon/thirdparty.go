package recon

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

// thirdPartyClient bounds OSINT lookups (crt.sh, wayback, subdomain
// sources) so a slow or hanging third-party service can never stall a scan.
//
// 45s, not 20s: measured live, crt.sh regularly answers in 14-17s and the
// Wayback CDX API in 30s+; at 20s both timed out on most scans, so the
// modules silently recorded nothing. The engine's 20-minute module deadline
// absorbs the worst case.
var thirdPartyClient = &http.Client{Timeout: 45 * time.Second}

// osintUserAgent is a browser-realistic UA for OSINT lookups: several
// third-party edges (web.archive.org included) reject or throttle the
// default Go client UA on sight — measured live at instant HTTP 429.
const osintUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"

// osintGet GETs a third-party OSINT URL with one automatic retry on
// transient failures (transport errors, 429 and 5xx — crt.sh and the CDX
// API both shed load with 502/503). The first success (any other status)
// is returned as-is; after the retry the last error is returned so callers
// can log WHY the lookup produced nothing instead of failing silently.
func osintGet(ctx context.Context, url string) (*http.Response, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			// 5s: 429 recovery windows are usually a few seconds; 2s
			// reliably re-hit the limit
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(5 * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", osintUserAgent)
		resp, err := thirdPartyClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("status %d (transient — retried once)", resp.StatusCode)
			continue
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("lookup failed")
	}
	return nil, lastErr
}
