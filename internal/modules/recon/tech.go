package recon

import (
	"context"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// Tech fingerprints technologies from the homepage headers and body.
type Tech struct{}

func (Tech) Name() string       { return "tech" }
func (Tech) MinMode() core.Mode { return core.ModePassive }

func (Tech) Phase() int { return 0 }

// headerTechs matches server/x-powered-by values.
var headerTechs = []struct{ match, name string }{
	{"nginx", "nginx"}, {"apache", "Apache"}, {"iis", "IIS"},
	{"cloudflare", "Cloudflare"}, {"litespeed", "LiteSpeed"},
	{"php", "PHP"}, {"asp.net", "ASP.NET"}, {"express", "Express"},
	{"next.js", "Next.js"}, {"django", "Django"}, {"laravel", "Laravel"},
}

// bodyTechs matches body signatures.
var bodyTechs = []struct {
	re   *regexp.Regexp
	name string
}{
	{regexp.MustCompile(`wp-content|wp-includes`), "WordPress"},
	{regexp.MustCompile(`__NEXT_DATA__|/_next/`), "Next.js"},
	{regexp.MustCompile(`nuxt|__NUXT__`), "Nuxt"},
	{regexp.MustCompile(`gtag\(|googletagmanager`), "Google Tag Manager"},
	{regexp.MustCompile(`react(-dom)?\.|data-reactroot`), "React"},
	{regexp.MustCompile(`vue(\.min)?\.js|data-v-[0-9a-f]{8}`), "Vue.js"},
	{regexp.MustCompile(`angular(\.min)?\.js|ng-app`), "Angular"},
	{regexp.MustCompile(`jquery(-|\.)[0-9]`), "jQuery"},
	{regexp.MustCompile(`bootstrap(\.min)?\.css`), "Bootstrap"},
	{regexp.MustCompile(`cdnjs\.cloudflare\.com|jsdelivr`), "CDN assets"},
	{regexp.MustCompile(`<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)`), "generator-meta"},
}

func (Tech) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	probe, err := mc.FetchScoped(ctx, base)
	if err != nil {
		return err
	}
	found := map[string]bool{}

	server := strings.ToLower(probe.Headers.Get("Server"))
	powered := strings.ToLower(probe.Headers.Get("X-Powered-By"))
	for _, h := range headerTechs {
		if strings.Contains(server, h.match) || strings.Contains(powered, h.match) {
			found[h.name] = true
		}
	}
	for _, b := range bodyTechs {
		if b.re.MatchString(probe.Body) {
			found[b.name] = true
		}
	}
	for name := range found {
		_ = mc.AddAsset(ctx, core.Asset{Value: name, AssetType: "tech", Metadata: map[string]string{"url": base}})
		if mc.Shared != nil {
			mc.Shared.AddTech(name)
		}
	}
	mc.Logf("technologies: %d", len(found))
	return nil
}
