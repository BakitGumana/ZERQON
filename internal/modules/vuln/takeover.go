package vuln

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// Takeover checks whether DNS names point at deprovisioned cloud services.
// A CNAME to a cloud host plus a takeover fingerprint means the attacker
// can claim the service and serve content as the target's subdomain.
type Takeover struct{}

func (Takeover) Name() string       { return "takeover" }
func (Takeover) MinMode() core.Mode { return core.ModeSafe }

// commonSubdomains are prefixes we check for dangling CNAMEs when the
// scan found no explicit subdomain list.
var takeoverPrefixes = []string{"www", "app", "api", "dev", "staging", "blog", "shop", "cdn", "assets", "docs", "status"}

// cloudFingerprints maps cloud-host suffixes to the response text shown
// when the service is unclaimed.
var cloudFingerprints = map[string][]string{
	"s3.amazonaws.com":                   {"NoSuchBucket", "The specified bucket does not exist"},
	"cloudfront.net":                     {"NoSuchDistribution", "The distribution does not exist"},
	"herokuapp.com":                      {"No such app", "herokucdn.com/error-pages"},
	"github.io":                          {"There isn't a GitHub Pages site here"},
	"azurewebsites.net":                  {"404 Web Site not found"},
	"azureedge.net":                      {"The requested content does not exist"},
	"blob.core.windows.net":              {"BlobNotFound", "Public access is not permitted"},
	"shopify.com":                        {"Sorry, this shop is currently unavailable"},
	"fastly.net":                         {"Fastly error: unknown domain"},
	"pantheonsite.io":                    {"The gods are wise, but do not know of the site"},
	"zendesk.com":                        {"Help Center Closed"},
	"tumblr.com":                         {"There's nothing here."},
	"wordpress.com":                      {"Do you want to register"},
	"ghost.io":                           {"The thing you were looking for is no longer here"},
	"netlify.app":                        {"Not Found - Request ID"},
	"vercel.app":                         {"DEPLOYMENT_NOT_FOUND"},
	"bitbucket.io":                       {"Repository not found"},
	"surge.sh":                           {"project not found"},
	"readme.io":                          {"Project doesnt exist... yet!"},
	"intercom.help":                      {"This page is reserved for artistic dogs"},
	"cargocollective.com":                {"404 Not Found"},
	"teamwork.com":                       {"Oops - We couldn't find that page"},
	"helpjuice.com":                      {"We could not find what you're looking for"},
	"helpscout.net":                      {"The page you're looking for doesn't exist"},
	"s3-website-us-east-1.amazonaws.com": {"NoSuchBucket"},
}

func (Takeover) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	u, err := url.Parse(base)
	if err != nil {
		return err
	}
	apex := strings.TrimPrefix(u.Hostname(), "www.")

	// candidate names: apex plus common subdomain prefixes
	names := []string{apex}
	for _, p := range takeoverPrefixes {
		names = append(names, p+"."+apex)
	}

	var mu sync.Mutex
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(mc.Settings.Concurrency)
	for _, name := range names {
		name := name
		g.Go(func() error {
			cname, err := net.DefaultResolver.LookupCNAME(gctx, name)
			if err != nil {
				return nil // NXDOMAIN etc.: not a takeover, just absent
			}
			cname = strings.TrimSuffix(cname, ".")
			if cname == name || cname == "" {
				return nil // not an alias
			}
			for suffix, sigs := range cloudFingerprints {
				if !strings.HasSuffix(cname, suffix) {
					continue
				}
				mu.Lock()
				err := checkTakeover(gctx, mc, name, cname, sigs)
				mu.Unlock()
				return err
			}
			return nil
		})
	}
	return g.Wait()
}

// checkTakeover fetches the DNS name and looks for the unclaimed-service
// fingerprint. Needs both the CNAME match and the fingerprint to report.
func checkTakeover(ctx context.Context, mc *core.ModuleContext, name, cname string, sigs []string) error {
	// third-party host: bypass scope, but still rate-limited via client
	scheme := "https://"
	resp, err := mc.Client.Get(ctx, scheme+name, nil)
	if err != nil {
		return nil // unreachable: cannot confirm, do not report
	}
	low := strings.ToLower(resp.Body)
	for _, sig := range sigs {
		if strings.Contains(low, strings.ToLower(sig)) {
			return mc.AddFinding(ctx, &core.Candidate{
				Title:       "Subdomain takeover possible — " + name,
				Severity:    core.SevHigh,
				Asset:       name,
				URL:         "https://" + name,
				Kind:        "subdomain-takeover:" + cname,
				Description: fmt.Sprintf("%s is a CNAME to %s, which serves the unclaimed-service page (%q). Registering that service would let an attacker host content on your subdomain.", name, cname, sig),
				Remediation: "Remove the dangling DNS record, or re-claim the service and verify domain ownership.",
				Prior:       0.8,
				Payload:     &core.Probe{Status: resp.Status, Body: resp.Body[:minLen(len(resp.Body), 200)]},
			})
		}
	}
	return nil
}

func minLen(a, b int) int {
	if a < b {
		return a
	}
	return b
}
