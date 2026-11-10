package vuln

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// Cloud probes public object-storage buckets whose names are derived from
// the target host (an extremely common misconfiguration shape) and reports
// buckets that allow listing. Bucket hosts are third-party, so lookups go
// through the client directly (like CT/Wayback), not the scope check.
type Cloud struct {
	MaxNames int
}

func (Cloud) Name() string       { return "cloud" }
func (Cloud) MinMode() core.Mode { return core.ModeSafe }

// bucketNames derives candidate bucket names from the target host.
func bucketNames(host string) []string {
	host = strings.ToLower(host)
	host = strings.TrimPrefix(host, "www.")
	if i := strings.Index(host, ":"); i >= 0 {
		host = host[:i]
	}
	parts := strings.Split(host, ".")
	name := parts[0]
	names := []string{name, name + "-backup", name + "-backups", name + "-assets",
		name + "-data", name + "-static", name + "-media", name + "-uploads", name + "-prod", name + "-dev"}
	if len(parts) > 1 {
		names = append(names, strings.Join(parts[:len(parts)-1], "-")) // host without TLD
	}
	return names
}

// bucketTargets builds provider URLs for a bucket name.
func bucketTargets(name string) []string {
	return []string{
		"https://" + name + ".s3.amazonaws.com/",
		"https://" + name + ".storage.googleapis.com/",
	}
}

// cloudTargets is a package var so tests can point bucket probes at a fake.
var cloudTargets = bucketTargets

func (m Cloud) Run(ctx context.Context, mc *core.ModuleContext) error {
	u, err := url.Parse(mc.Settings.Target)
	if err != nil || u.Host == "" {
		return nil
	}
	names := bucketNames(u.Host)
	max := m.MaxNames
	if max <= 0 {
		max = 12
	}
	if len(names) > max {
		names = names[:max]
	}
	for _, n := range names {
		for _, bu := range cloudTargets(n) {
			if ctx.Err() != nil {
				return nil
			}
			// third-party host: direct client, not scope-bound
			resp, err := mc.Client.Get(ctx, bu, nil)
			if err != nil {
				continue // NXDOMAIN / connection refused: normal
			}
			if resp.Status == 200 && strings.Contains(resp.Body, "<ListBucketResult") {
				if err := mc.AddFinding(ctx, &core.Candidate{
					Title:    fmt.Sprintf("Public cloud bucket with listing enabled — %s", n),
					Severity: core.SevHigh,
					Asset:    bu, URL: bu, Kind: "cloud-bucket:" + n,
					Description: fmt.Sprintf("%s returns an XML bucket listing. Anyone can enumerate every object stored in this bucket.", bu),
					Remediation: "Disable public listing, remove public ACLs, and block public access at the account level.",
					Prior:       0.9, Deterministic: true,
				}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
