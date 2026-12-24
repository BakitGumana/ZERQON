package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Subdomains combines certificate-transparency lookup with a DNS brute of
// common names, then verifies each candidate resolves.
type Subdomains struct{}

func (Subdomains) Name() string       { return "subdomains" }
func (Subdomains) MinMode() core.Mode { return core.ModePassive }

func (Subdomains) Phase() int { return 0 }

var commonSubs = []string{
	"www", "mail", "api", "dev", "staging", "stage", "test", "beta", "demo",
	"blog", "shop", "store", "admin", "portal", "vpn", "cdn", "static",
	"assets", "img", "images", "docs", "git", "gitlab", "jenkins", "ci",
	"app", "mobile", "m", "login", "dashboard", "panel", "ns1", "ns2",
	"smtp", "pop", "imap", "ftp", "remote", "gateway", "edge", "status",
	"support", "news", "internal", "intranet", "backup", "old", "new",
}

func (Subdomains) Run(ctx context.Context, mc *core.ModuleContext) error {
	host, err := core.NormalizeHost(mc.Settings.Target)
	if err != nil {
		return err
	}

	found := map[string]bool{}

	// 1. crt.sh certificate transparency
	if entries, err := crtshSubs(ctx, mc, host); err == nil {
		for _, s := range entries {
			found[s] = true
		}
		mc.Logf("crt.sh: %d names", len(entries))
	} else {
		mc.Logf("crt.sh unavailable: %v", err)
	}

	// 2. DNS brute of common names
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(mc.Settings.Concurrency)
	var mu = make(chan struct{}, 1) // lightweight lock
	for _, sub := range commonSubs {
		sub := sub
		g.Go(func() error {
			name := sub + "." + host
			ips, err := net.DefaultResolver.LookupHost(gctx, name)
			if err == nil && len(ips) > 0 {
				mu <- struct{}{}
				found[strings.ToLower(name)] = true
				<-mu
			}
			return nil
		})
	}
	_ = g.Wait()

	// 3. Verify and record
	n := 0
	for name := range found {
		// dot-boundary match (same rule as crtshSubs): "testexample.com"
		// is not a subdomain of "example.com"
		if name == host || !strings.HasSuffix(name, "."+host) {
			continue
		}
		if _, err := net.DefaultResolver.LookupHost(ctx, name); err != nil {
			continue // from crt.sh, no longer resolving (or scan stopped)
		}
		_ = mc.AddAsset(ctx, core.Asset{Value: name, AssetType: "subdomain"})
		n++
	}
	mc.Logf("subdomains: %d resolving", n)
	return nil
}

func crtshSubs(ctx context.Context, mc *core.ModuleContext, host string) ([]string, error) {
	if !mc.CanRequest(ctx) {
		return nil, fmt.Errorf("budget")
	}
	// osintGet retries 5xx/429/timeouts once - crt.sh wildcard queries
	// routinely take 15s+ and shed load with 502/503
	resp, err := osintGet(ctx, "https://crt.sh/?q=%25."+host+"&output=json")
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("crt.sh status %d", resp.StatusCode)
	}
	var entries []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, e := range entries {
		for _, n := range strings.Split(e.NameValue, "\n") {
			n = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(n, "*.")))
			// dot-boundary match: HasSuffix alone would count
			// "m.testexample.com" as a subdomain of "example.com"
			if n == host || strings.HasSuffix(n, "."+host) {
				out[n] = true
			}
		}
	}
	res := make([]string, 0, len(out))
	for n := range out {
		res = append(res, n)
	}
	return res, nil
}
