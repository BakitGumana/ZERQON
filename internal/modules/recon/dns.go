package recon

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/doh"
)

// DNS collects A, MX, NS and TXT records for the target host.
type DNS struct{}

func (DNS) Name() string       { return "dns" }
func (DNS) MinMode() core.Mode { return core.ModePassive }

func (DNS) Phase() int { return 0 }

func (DNS) Run(ctx context.Context, mc *core.ModuleContext) error {
	host, err := core.NormalizeHost(mc.Settings.Target)
	if err != nil {
		return err
	}

	// --doh routes every lookup through the DNS-over-HTTPS resolver.
	var r interface {
		LookupHost(ctx context.Context, host string) ([]string, error)
		LookupMX(ctx context.Context, host string) ([]*net.MX, error)
		LookupNS(ctx context.Context, host string) ([]*net.NS, error)
		LookupTXT(ctx context.Context, host string) ([]string, error)
	}
	if mc.Settings.DoH != "" {
		r = doh.New(mc.Settings.DoH)
	} else {
		r = &net.Resolver{}
	}

	if ips, err := r.LookupHost(ctx, host); err == nil {
		for _, ip := range ips {
			_ = mc.AddAsset(ctx, core.Asset{Value: ip, AssetType: "ip", Metadata: map[string]string{"host": host}})
		}
		mc.Logf("A records: %d", len(ips))
	}

	if mx, err := r.LookupMX(ctx, host); err == nil {
		for _, m := range mx {
			_ = mc.AddAsset(ctx, core.Asset{Value: strings.TrimSuffix(m.Host, "."), AssetType: "mx", Metadata: map[string]string{"pref": fmt.Sprint(m.Pref)}})
		}
	}

	if ns, err := r.LookupNS(ctx, host); err == nil {
		for _, n := range ns {
			_ = mc.AddAsset(ctx, core.Asset{Value: strings.TrimSuffix(n.Host, "."), AssetType: "ns"})
		}
	}

	if txt, err := r.LookupTXT(ctx, host); err == nil {
		for _, t := range txt {
			if strings.HasPrefix(t, "v=spf1") {
				_ = mc.AddAsset(ctx, core.Asset{Value: t, AssetType: "txt-spf"})
			} else if strings.HasPrefix(t, "v=DMARC1") {
				_ = mc.AddAsset(ctx, core.Asset{Value: t, AssetType: "txt-dmarc"})
			}
		}
	}
	return nil
}
