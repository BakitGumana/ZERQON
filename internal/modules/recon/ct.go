package recon

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// CT records certificate-transparency entries for the target.
type CT struct{}

func (CT) Name() string       { return "ct" }
func (CT) MinMode() core.Mode { return core.ModePassive }

func (CT) Phase() int { return 0 }

func (CT) Run(ctx context.Context, mc *core.ModuleContext) error {
	host, err := core.NormalizeHost(mc.Settings.Target)
	if err != nil {
		return err
	}
	if !mc.CanRequest(ctx) {
		mc.Logf("ct: skipped (request budget exhausted)")
		return nil
	}
	// osintGet retries 5xx/429/timeouts once - crt.sh sheds load with
	// 502/503 and single attempts timed out on most scans
	resp, err := osintGet(ctx, "https://crt.sh/?q="+host+"&output=json")
	if err != nil {
		// visible, not fatal: the operator must see WHY there are no results
		mc.Logf("crt.sh unavailable: %v", err)
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		mc.Logf("crt.sh unavailable: status %d", resp.StatusCode)
		return nil
	}
	var entries []struct {
		CommonName string `json:"common_name"`
		NotAfter   string `json:"not_after"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		mc.Logf("crt.sh unavailable: bad response: %v", err)
		return nil
	}
	seen := map[string]bool{}
	for _, e := range entries {
		cn := strings.ToLower(e.CommonName)
		// dot-boundary match: HasSuffix alone would count
		// "testexample.com" as a certificate of "example.com"
		if cn == "" || seen[cn] || !(cn == host || strings.HasSuffix(cn, "."+host)) {
			continue
		}
		seen[cn] = true
		_ = mc.AddAsset(ctx, core.Asset{
			Value:     cn,
			AssetType: "certificate",
			Metadata:  map[string]string{"not_after": e.NotAfter},
		})
	}
	mc.Logf("certificates: %d", len(seen))
	return nil
}
