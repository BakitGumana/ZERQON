package scraper

import (
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// classifyPage labels a fetched response honestly (methodology Step 2: a
// 200 with a tiny body is not success — it is a shell or a WAF page, and
// mislabeling it produces the "the site is empty" garbage dump).
//
// Order matters: status codes first, then content type, then body shape.
// The shell markers (#root/#app/#__next + a module script) outrank the
// generic "little text" signals because SPAs genuinely render later.
func classifyPage(code int, contentType string, body []byte, page *Page) string {
	ct := strings.ToLower(contentType)
	// A bot-mitigation interstitial can arrive as 403, 429 or even 200. It
	// must never be mistaken for a login wall or an empty site: that is how
	// "blocked" silently became "nothing here".
	if detectChallenge(code, nil, body) != "" {
		return kindChallenge
	}
	switch {
	case code == 401 || code == 403:
		return kindLogin
	case code == 429:
		return kindError
	case code >= 400:
		return kindError
	}
	switch {
	case strings.Contains(ct, "json"):
		return kindJSON
	case ct != "" && !strings.Contains(ct, "html") && !strings.Contains(ct, "text"):
		return kindAsset
	}

	markers := shellMarkers(body, page)
	textLen := page.TextLen

	switch {
	case markers && textLen < 1024 && len(body) <= shellMaxBody:
		// mount div + module scripts + no rendered text = SPA shell. The
		// body cap is generous because hosted platforms inject large
		// inline config/analytics blocks (a 10 KB Base44 login shell is
		// still a shell, not a WAF page).
		return kindShell
	case hasPasswordForm(page):
		return kindLogin
	case !markers && textLen < wafEmptyText && len(page.Links) == 0 && len(page.Images) == 0:
		return kindWAFEmpty
	default:
		return kindContent
	}
}

// shellMarkers reports whether the HTML carries SPA mount points and
// module/bundled scripts.
func shellMarkers(body []byte, page *Page) bool {
	s := strings.ToLower(string(body))
	mount := strings.Contains(s, `id="root"`) || strings.Contains(s, `id="app"`) ||
		strings.Contains(s, `id="__next"`) || strings.Contains(s, "id=root") ||
		strings.Contains(s, "id=app")
	module := false
	for _, sc := range page.Scripts {
		if strings.Contains(strings.ToLower(sc), "assets/") ||
			strings.Contains(sc, "chunk") || strings.Contains(sc, "main.") ||
			strings.Contains(sc, "index.") || strings.Contains(sc, "app.") {
			module = true
			break
		}
	}
	return mount && module && len(page.Scripts) > 0
}

// hasPasswordForm checks whether any form carries a password control.
func hasPasswordForm(p *Page) bool {
	for _, f := range p.Forms {
		for _, fl := range f.Fields {
			if fl.Type == "password" {
				return true
			}
		}
	}
	return false
}

// sameHostURL resolves ref against base and reports whether it stays on
// the scrape's host (the scope boundary). Returns nil for URLs that must
// not be followed (different host, non-http schemes, fragments-only).
func sameHostURL(base *url.URL, ref string) *url.URL {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "#") ||
		strings.HasPrefix(ref, "javascript:") || strings.HasPrefix(ref, "data:") ||
		strings.HasPrefix(ref, "mailto:") || strings.HasPrefix(ref, "tel:") {
		return nil
	}
	u, err := base.Parse(ref)
	if err != nil {
		return nil
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil
	}
	// host:port is the boundary — a dev site on :8443 is a different
	// origin from the same host on :80, and mixing them breaks auth.
	if u.Host != base.Host {
		return nil
	}
	// the SCHEME follows the operator's target. Stale sitemaps and
	// hand-written links advertise http:// on an https:// target (and the
	// reverse): same host with the other default port is a DIFFERENT
	// origin (80 vs 443), and fetching it against a 443-only server burns
	// a full request timeout per URL — the run looks hung for nothing.
	// Rewrite to the origin that demonstrably works.
	u.Scheme = base.Scheme
	u.Fragment = ""
	return u
}

// absoluteURL resolves ref against base and returns it when it is an
// absolute http(s) URL (same host or not). Nil for non-navigable refs.
func absoluteURL(base *url.URL, ref string) *url.URL {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "#") ||
		strings.HasPrefix(ref, "javascript:") || strings.HasPrefix(ref, "data:") ||
		strings.HasPrefix(ref, "mailto:") || strings.HasPrefix(ref, "tel:") {
		return nil
	}
	u, err := base.Parse(ref)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil
	}
	u.Fragment = ""
	return u
}

// sameSiteURL resolves ref and returns it when it shares the base's
// registrable domain (app.example.com ↔ cdn.example.com). This is how a
// hosted platform's asset/CDN bundle is fetched without opening the run to
// arbitrary foreign hosts. Same host is always same-site.
func sameSiteURL(base *url.URL, ref string) *url.URL {
	u := absoluteURL(base, ref)
	if u == nil {
		return nil
	}
	if u.Host == base.Host {
		return u
	}
	baseSite, berr := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(base.Hostname()))
	refSite, rerr := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(u.Hostname()))
	if berr != nil || rerr != nil || baseSite != refSite {
		return nil
	}
	return u
}
