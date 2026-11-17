package recon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// Wayback pulls historical URLs from the Wayback Machine CDX API.
type Wayback struct{}

func (Wayback) Name() string       { return "wayback" }
func (Wayback) MinMode() core.Mode { return core.ModePassive }

func (Wayback) Phase() int { return 0 }

// waybackCdxBase is the CDX API endpoint (package var: tests point it at
// a mock server).
var waybackCdxBase = "http://web.archive.org/cdx/search/cdx"

func (Wayback) Run(ctx context.Context, mc *core.ModuleContext) error {
	host, err := core.NormalizeHost(mc.Settings.Target)
	if err != nil {
		return err
	}
	if !mc.CanRequest(ctx) {
		return nil
	}
	u := waybackCdxBase + "?url=" +
		url.QueryEscape("*."+host+"/*") +
		"&output=json&collapse=urlkey&fl=original&limit=500"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := thirdPartyClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	var rows [][]string
	if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
		return nil
	}
	n := 0
	for i, row := range rows {
		if i == 0 || len(row) == 0 {
			continue // header row
		}
		orig := strings.TrimSpace(row[0])
		if orig == "" {
			continue
		}
		// scope invariant (audit H-3): CDX rows are attacker-influenceable
		// archival URLs — never let one into Shared.Pages (browser
		// navigation target) unless it is inside the scan scope and https
		if !mc.Scope.InScope(orig) || !strings.HasPrefix(strings.ToLower(orig), "https://") {
			continue
		}
		_ = mc.AddAsset(ctx, core.Asset{Value: orig, AssetType: "endpoint", Metadata: map[string]string{"source": "wayback"}})
		mc.Shared.AddPage(orig)
		n++
	}
	mc.Logf("wayback urls: %d", n)
	return nil
}
