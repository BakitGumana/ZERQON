package recon

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Wayback pulls historical URLs from the Wayback Machine CDX API.
type Wayback struct{}

func (Wayback) Name() string       { return "wayback" }
func (Wayback) MinMode() core.Mode { return core.ModePassive }

func (Wayback) Phase() int { return 0 }

// waybackCdxBase is the CDX API endpoint (package var: tests point it at
// a mock server). HTTPS: the plain-http endpoint is deprecated and hangs
// on many networks, which is how this module silently produced nothing.
var waybackCdxBase = "https://web.archive.org/cdx/search/cdx"

func (Wayback) Run(ctx context.Context, mc *core.ModuleContext) error {
	host, err := core.NormalizeHost(mc.Settings.Target)
	if err != nil {
		return err
	}
	if !mc.CanRequest(ctx) {
		mc.Logf("wayback: skipped (request budget exhausted)")
		return nil
	}
	u := waybackCdxBase + "?url=" +
		url.QueryEscape("*."+host+"/*") +
		"&output=json&collapse=urlkey&fl=original&limit=500"
	// osintGet retries 5xx/429/timeouts once - the CDX API sheds load with
	// 503s and a single attempt produced zero results on most scans
	resp, err := osintGet(ctx, u)
	if err != nil {
		// visible, not fatal: a passive source being down must never fail
		// the scan, but the operator must see WHY there are no results
		mc.Logf("wayback unavailable: %v", err)
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		mc.Logf("wayback unavailable: CDX status %d", resp.StatusCode)
		return nil
	}
	var rows [][]string
	if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
		mc.Logf("wayback unavailable: bad CDX response: %v", err)
		return nil
	}
	total, n := 0, 0
	for i, row := range rows {
		if i == 0 || len(row) == 0 {
			continue // header row
		}
		total++
		orig := strings.TrimSpace(row[0])
		if orig == "" {
			continue
		}
		// scope invariant (audit H-3): CDX rows are attacker-influenceable
		// archival URLs - never let one into Shared.Pages (browser
		// navigation target) unless it is inside the scan scope and https
		if !mc.Scope.InScope(orig) || !strings.HasPrefix(strings.ToLower(orig), "https://") {
			continue
		}
		_ = mc.AddAsset(ctx, core.Asset{Value: orig, AssetType: "endpoint", Metadata: map[string]string{"source": "wayback"}})
		mc.Shared.AddPage(orig)
		n++
	}
	if total == 0 {
		mc.Logf("wayback: CDX returned no captures for this host")
	} else {
		mc.Logf("wayback urls: %d (of %d archived, rest off-scope or plain http)", n, total)
	}
	return nil
}
