package scraper

import (
	"net/url"
	"strings"
)

// Dictionary wordlists (v3 C1, multi-stack discovery). The old 47-entry
// dictionary was 44% PHP and root-only: a Node target scored zero hits,
// and an app mounted under /app/ never saw /app/admin/. These lists are
// categorized so the pass can lead with the DETECTED stack, try candidates
// under the target's own subpath as well as the root, and spend its budget
// on the highest-value probes first.
//
// Probe order (dictCandidates): robots.txt Disallow extras → detected
// stacks (most hits first) → general dirs → config paths → the remaining
// stacks' lists. Directories carry trailing slashes (an Apache /images
// 404s where /images/ lists).

// generalDirs: framework-agnostic directory guesses. The 23 from the v2
// dictionary plus 15 recurring additions.
var generalDirs = []string{
	"admin/", "administrator/", "api/", "app/", "assets/", "backup/", "beta/",
	"data/", "db/", "dev/", "docs/", "downloads/", "files/", "images/",
	"img/", "internal/", "media/", "old/", "private/", "static/", "staging/",
	"test/", "uploads/",
	// v3 additions
	"archive/", "cgi-bin/", "config/", "conf/", "content/", "demo/", "dist/",
	"lib/", "library/", "public/", "site/", "src/", "storage/", "tmp/",
	"web/",
}

// phpPaths: 21 from the v2 dictionary (the recurring case) plus 4
// WordPress/PHP staples.
var phpPaths = []string{
	"admin.php", "config.php", "dashboard.php", "db.php", "home.php",
	"info.php", "install.php", "list.php", "login.php", "main.php",
	"phpinfo.php", "register.php", "registration.php", "search.php",
	"sign-up.php", "signup.php", "status.php", "test.php", "upload.php",
	"user.php", "view.php",
	// v3 additions
	"wp-login.php", "wp-admin/", "xmlrpc.php", "setup.php",
}

// aspnetPaths: IIS/ASP.NET surfaces.
var aspnetPaths = []string{
	"web.config", "trace.axd", "elmah.axd", "scripts/", "App_Data/",
	"aspnet_client/", "default.aspx",
}

// javaPaths: Tomcat/Jetty/Spring surfaces.
var javaPaths = []string{
	"WEB-INF/web.xml", "META-INF/", "manager/html", "jmx-console/",
	"status", "actuator/health", "swagger-ui.html", "jsp/", "servlet/",
	"faces/",
}

// nodePaths: Node/JS runtime artifacts a misconfigured host serves.
var nodePaths = []string{
	"package.json", "server.js", "app.js", "yarn.lock", "npm-debug.log",
}

// pythonPaths: WSGI/ASGI/Django artifacts.
var pythonPaths = []string{
	"app.py", "manage.py", "wsgi.py", "asgi.py",
}

// rubyPaths: Rack/Rails artifacts.
var rubyPaths = []string{
	"config.ru", "Gemfile.lock",
}

// goPaths: Go module artifacts.
var goPaths = []string{
	"go.mod",
}

// configPaths: deployment/config files and the three v2 recon paths
// (.env, .git/HEAD, server-status) that used to ride inline.
var configPaths = []string{
	".env", ".env.local", ".env.production", ".git/HEAD", ".git/config",
	".htaccess", "Dockerfile", "docker-compose.yml", "crossdomain.xml",
	"server-status", ".well-known/security.txt", "composer.json",
}

// stackOrder is the deterministic tail order for undetected stacks.
var stackOrder = []string{"php", "aspnet", "java", "node", "python", "ruby", "go"}

// stackLists maps a detected stack to its candidate list.
var stackLists = map[string][]string{
	"php":    phpPaths,
	"aspnet": aspnetPaths,
	"java":   javaPaths,
	"node":   nodePaths,
	"python": pythonPaths,
	"ruby":   rubyPaths,
	"go":     goPaths,
}

// dictCandidates orders and dedupes the dictionary pass: robots extras →
// detected stacks → general dirs → config paths → the remaining stacks'
// lists. First occurrence wins; entries are normalized to have no leading
// slash (the probe joins them onto each base path).
func dictCandidates(extras, detected []string) []string {
	ordered := make([]string, 0, len(generalDirs)+len(configPaths)+64)
	ordered = append(ordered, extras...)
	for _, st := range detected {
		ordered = append(ordered, stackLists[st]...)
	}
	ordered = append(ordered, generalDirs...)
	ordered = append(ordered, configPaths...)
	det := map[string]bool{}
	for _, st := range detected {
		det[st] = true
	}
	for _, st := range stackOrder {
		if !det[st] {
			ordered = append(ordered, stackLists[st]...)
		}
	}
	seen := make(map[string]bool, len(ordered))
	out := make([]string, 0, len(ordered))
	for _, p := range ordered {
		// strip only the LEADING slash: trailing slashes are semantic
		// (an Apache /images 404s where /images/ lists)
		p = strings.TrimPrefix(strings.TrimSpace(p), "/")
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// dictBases returns the path prefixes every candidate is tried under: the
// root first, then the target's own subpath - an /app/ deployment gets
// /app/admin/ as well as /admin/, because most real stacks mount the app
// below the host root.
func dictBases(base *url.URL) []string {
	bases := []string{"/"}
	if bp := base.Path; bp != "" && bp != "/" {
		if !strings.HasSuffix(bp, "/") {
			bp += "/"
		}
		bases = append(bases, bp)
	}
	return bases
}
