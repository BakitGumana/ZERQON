package vuln

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// ExposedFiles probes common sensitive paths. Every candidate carries a
// soft-404 baseline probe, so the verification pipeline suppresses custom
// 404 pages — the module never trusts a bare 200.
type ExposedFiles struct{}

func (ExposedFiles) Name() string       { return "exposed_files" }
func (ExposedFiles) MinMode() core.Mode { return core.ModeSafe }

type exposedPath struct {
	path     string
	severity core.Severity
	kind     string
	desc     string
}

var exposedPaths = []exposedPath{
	{"/.env", core.SevCritical, "env-file", "Environment file may expose app secrets, DB credentials and API keys."},
	{"/.env.local", core.SevCritical, "env-file", "Environment file may expose app secrets."},
	{"/.env.production", core.SevCritical, "env-file", "Production environment file may expose secrets."},
	{"/.git/config", core.SevCritical, "git-repo", "Exposed .git directory leaks the full source history."},
	{"/.git/HEAD", core.SevCritical, "git-repo", "Exposed .git directory leaks the full source history."},
	{"/.svn/entries", core.SevHigh, "svn-repo", "Exposed SVN metadata."},
	{"/.aws/credentials", core.SevCritical, "aws-creds", "AWS credentials file."},
	{"/.ssh/id_rsa", core.SevCritical, "ssh-key", "Private SSH key exposed."},
	{"/id_rsa", core.SevCritical, "ssh-key", "Private SSH key exposed."},
	{"/.npmrc", core.SevHigh, "npmrc", "npm config may contain registry tokens."},
	{"/.htaccess", core.SevMedium, "htaccess", "Apache config exposure."},
	{"/.htpasswd", core.SevHigh, "htpasswd", "Password file for HTTP auth."},
	{"/.DS_Store", core.SevLow, "ds-store", "macOS directory listing leak."},
	{"/backup.sql", core.SevCritical, "db-dump", "Database dump exposed."},
	{"/database.sql", core.SevCritical, "db-dump", "Database dump exposed."},
	{"/dump.sql", core.SevCritical, "db-dump", "Database dump exposed."},
	{"/db.sql", core.SevCritical, "db-dump", "Database dump exposed."},
	{"/backup.zip", core.SevHigh, "backup-archive", "Backup archive exposed."},
	{"/site.tar.gz", core.SevHigh, "backup-archive", "Site archive exposed."},
	{"/config.php.bak", core.SevHigh, "config-backup", "Config backup may contain credentials."},
	{"/wp-config.php.bak", core.SevHigh, "config-backup", "WordPress config backup."},
	{"/web.config", core.SevMedium, "web-config", "IIS config exposure."},
	{"/phpinfo.php", core.SevMedium, "phpinfo", "phpinfo reveals server internals."},
	{"/info.php", core.SevMedium, "phpinfo", "phpinfo reveals server internals."},
	{"/server-status", core.SevMedium, "server-status", "Apache status page reveals requests."},
	{"/actuator/env", core.SevCritical, "actuator", "Spring Boot actuator env may expose secrets."},
	{"/actuator/health", core.SevLow, "actuator-health", "Actuator health endpoint exposure."},
	{"/swagger.json", core.SevMedium, "api-spec", "API specification exposed."},
	{"/api-docs", core.SevMedium, "api-docs", "API documentation exposed."},
	{"/credentials.json", core.SevCritical, "creds-json", "Credentials file exposed."},
	{"/service-account.json", core.SevCritical, "creds-json", "Cloud service-account key exposed."},
	{"/.bash_history", core.SevHigh, "history-file", "Shell history may reveal commands and secrets."},
	{"/.gitlab-ci.yml", core.SevLow, "ci-config", "CI config exposure."},
	{"/Jenkinsfile", core.SevLow, "ci-config", "Jenkins pipeline exposed."},
	{"/composer.lock", core.SevInfo, "lock-file", "Dependency lock file reveals exact versions."},
	{"/package.json", core.SevInfo, "lock-file", "Package manifest reveals dependencies."},
}

func (ExposedFiles) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := normalizeTarget(mc.Settings.Target)
	if err != nil {
		return err
	}

	// Soft-404 baseline: a path that should never exist.
	baseline, err := mc.FetchScoped(ctx, base+"/rmw-probe-"+randToken()+".sql")
	if err != nil {
		return nil // target unreachable or out of scope: skip quietly
	}

	// user wordlist packs: wordlists/exposed.txt next to the config dir —
	// one path per line, appended to the built-in list (deduped)
	paths := exposedPaths
	if extra := loadUserWordlist("exposed"); len(extra) > 0 {
		seen := map[string]bool{}
		for _, ep := range paths {
			seen[ep.path] = true
		}
		for _, line := range extra {
			path := strings.TrimSpace(line)
			if path == "" || !strings.HasPrefix(path, "/") || seen[path] {
				continue
			}
			seen[path] = true
			paths = append(paths, exposedPath{path: path, severity: core.SevMedium, kind: "user-wordlist",
				desc: "User-supplied wordlist entry — assess what this endpoint exposes in the context of this application."})
		}
		mc.Logf("exposed_files: %d paths from user wordlist pack", len(extra))
	}

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(mc.Settings.Concurrency)
	for _, ep := range paths {
		ep := ep
		g.Go(func() error {
			if !mc.CanRequest(gctx) {
				return nil
			}
			resp, err := mc.FetchScoped(gctx, base+ep.path)
			if err != nil {
				return nil
			}
			// Record interesting-but-not-vulnerable assets.
			if ep.kind == "lock-file" {
				_ = mc.AddAsset(gctx, core.Asset{Value: base + ep.path, AssetType: "endpoint"})
				return nil
			}
			if resp.Status != 200 {
				return nil
			}
			body := resp.Body
			if len(body) > 4096 {
				body = body[:4096]
			}
			baseProbe := *baseline
			if len(baseProbe.Body) > 4096 {
				baseProbe.Body = baseProbe.Body[:4096]
			}
			if err := mc.AddFinding(gctx, &core.Candidate{
				Title:       fmt.Sprintf("Exposed %s", ep.path),
				Severity:    ep.severity,
				Asset:       ep.path,
				URL:         base + ep.path,
				Kind:        ep.kind,
				Description: ep.desc,
				Remediation: "Remove the file from the web root or deny access at the web server.",
				Baseline:    &baseProbe,
				Payload:     &core.Probe{Status: resp.Status, Headers: resp.Headers, Body: body},
				Resend: func(rctx context.Context) (*core.Probe, error) {
					return mc.FetchScoped(rctx, base+ep.path)
				},
			}); err != nil {
				return err
			}
			return nil
		})
	}
	return g.Wait()
}

func normalizeTarget(target string) (string, error) {
	return core.BaseURL(target)
}

// loadUserWordlist reads wordlists/<name>.txt from the roastmywebsite
// config directory (one path per line, '#' comments allowed). Missing
// file = empty list, never an error: packs are optional.
func loadUserWordlist(name string) []string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(dir, "roastmywebsite", "wordlists", name+".txt"))
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

func randToken() string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 12)
	for i := range b {
		b[i] = chars[rand.Intn(len(chars))]
	}
	return string(b)
}
