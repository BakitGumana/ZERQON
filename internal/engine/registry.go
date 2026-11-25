// Package engine assembles the module registry.
package engine

import (
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/modules/recon"
	"github.com/IloveSinigang666/zerqon/internal/modules/vuln"
)

// DefaultRegistry returns every available module.
func DefaultRegistry() []core.Module {
	return []core.Module{
		// recon
		recon.DNS{},
		recon.Subdomains{},
		recon.CT{},
		recon.Wayback{},
		recon.Crawl{},
		recon.Tech{},
		recon.Ports{},
		recon.Secrets{},
		recon.JSAnalysis{},
		// vuln
		vuln.Headers{},
		vuln.CVE{},
		vuln.TLS{},
		vuln.APIDiscovery{},
		vuln.APISecurity{},
		vuln.Cloud{},
		vuln.EmailSecurity{},
		vuln.Injection{},
		vuln.XSS{},
		vuln.SSRF{},
		vuln.IDOR{},
		vuln.Auth{},
		vuln.JWTDeep{},
		vuln.Log4Shell{},
		vuln.NoSQLInjection{},
		vuln.CRLFInjection{},
		vuln.MethodOverride{},
		vuln.StoredXSS{},
		vuln.EmailInjection{},
		vuln.LFIWrappers{},
		vuln.SRICheck{},
		vuln.DirectoryBruteforce{},
		vuln.WebSocketProbe{},
		vuln.OAuthTester{},
		vuln.SAMLTester{},
		vuln.RequestSmuggling{},
		vuln.AuthMatrix{},
		vuln.Browser{},
		vuln.DOMXSS{},
		vuln.HTTPOOB{},
		vuln.DNSOOB{},
		vuln.OpenRedirect{},
		vuln.CORS{},
		vuln.HostHeader{},
		vuln.CacheDeception{},
		vuln.CachePoisoning{},
		vuln.APIBolaDeep{},
		vuln.Takeover{},
		vuln.CSRF{},
		vuln.GraphQL{},
		vuln.Session{},
		vuln.ExposedFiles{},
		vuln.Playbook{},
		vuln.SSTI{},
		vuln.Pollution{},
		vuln.MassAssign{},
		vuln.HeaderRefl{},
		vuln.ResetPoison{},
		vuln.RaceDetect{},
		vuln.BizLogic{},
	}
}
