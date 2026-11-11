package recon

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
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
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://crt.sh/?q="+host+"&output=json", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil // passive module: skip quietly on failure
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	var entries []struct {
		CommonName string `json:"common_name"`
		NotAfter   string `json:"not_after"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil
	}
	seen := map[string]bool{}
	for _, e := range entries {
		cn := strings.ToLower(e.CommonName)
		if cn == "" || seen[cn] || !strings.HasSuffix(cn, host) {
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
