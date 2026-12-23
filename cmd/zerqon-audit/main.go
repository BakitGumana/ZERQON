// zerqon-audit: dev utility — a REAL end-to-end console audit, not a visual
// skim. It boots the console over a THROWAWAY database (never the user's
// zerqon.db), seeds it through the live API with authentic data (two real
// scans against a local fixture site, a scraper run, repeater tabs,
// notes, triage), then drives every screen in a headless Chrome and
// reports:
//
//  1. JS exceptions + unhandled rejections per screen
//  2. horizontal overflow (elements sticking out of the viewport)
//  3. covered / non-clickable controls (elementFromPoint under another node)
//  4. scroll containers whose content overflows but cannot scroll
//  5. text touching (or overflowing) card borders — the spacing contract
//  6. a click pass over every visible button/tab/nav (a denylist keeps
//     side-effectful controls out), recording errors afterwards
//  7. an API smoke pass over the GET endpoints the console reads
//
// Usage: go run ./cmd/zerqon-audit <outDir> [staticDir]
// Screenshots land in <outDir>, the machine-readable summary in
// <outDir>/audit-report.json, and a human summary on stdout.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"

	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/web"
)

// ---- fixture site: a small local "target" with just enough surface for
// the analyst mission to produce real findings (missing headers, an
// X-Forwarded-For admin bypass, a login form, crawlable blog pages). ----

func fixtureMux() *http.ServeMux {
	mux := http.NewServeMux()
	index := `<!doctype html><html><head><title>Acme Demo</title><meta name="generator" content="AcmeCMS 1.4.2"></head>
<body><h1>Acme Demo Site</h1>
<nav><a href="/about">About</a> <a href="/login">Login</a> <a href="/admin">Admin</a> <a href="/blog/1">Blog</a></nav>
<!-- TODO: remove debug endpoint before prod -->
<p>Welcome to the acme demo target used by the console audit.</p>
<form method="POST" action="/login"><input name="user"><input name="pass" type="password"><button type="submit">Sign in</button></form>
</body></html>`
	pages := map[string]string{
		"/":           index,
		"/about":      strings.Replace(index, "Welcome to the acme", "About the acme", 1),
		"/login":      strings.Replace(index, "Welcome to the acme", "Sign in to acme", 1),
		"/robots.txt": "User-agent: *\nDisallow: /admin\n",
	}
	for p, body := range pages {
		b := body
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "nginx/1.18.0")
			w.Header().Set("X-Powered-By", "AcmeCMS/1.4.2")
			// deliberate: no CSP, no HSTS, no X-Content-Type-Options
			if r.URL.Path == "/login" && r.Method == http.MethodPost {
				w.Header().Set("Location", "/")
				w.WriteHeader(http.StatusFound)
				return
			}
			_, _ = io.WriteString(w, b)
		})
	}
	for i := 1; i <= 3; i++ {
		n := i
		mux.HandleFunc(fmt.Sprintf("/blog/%d", n), func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "nginx/1.18.0")
			var sb strings.Builder
			sb.WriteString("<!doctype html><html><head><title>Blog post</title></head><body><h1>Post ")
			fmt.Fprintf(&sb, "%d</h1>", n)
			// long content: gives the scraper something to extract and the
			// console scroll containers something genuinely scrollable
			for j := 0; j < 60; j++ {
				fmt.Fprintf(&sb, "<p>Paragraph %d of post %d with enough words to make this page genuinely long for scrolling audits.</p>", j, n)
			}
			if n < 3 {
				fmt.Fprintf(&sb, `<a href="/blog/%d">next post</a>`, n+1)
			}
			sb.WriteString(`<a href="/">home</a></body></html>`)
			_, _ = io.WriteString(w, sb.String())
		})
	}
	// the authz-bypass lure the recon module looks for: 403 anonymous,
	// 200 when the request claims to come from localhost
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		if r.Header.Get("X-Forwarded-For") == "127.0.0.1" {
			_, _ = io.WriteString(w, "<html><body><h1>Admin panel</h1></body></html>")
			return
		}
		http.Error(w, "forbidden", http.StatusForbidden)
	})
	mux.HandleFunc("/api/user", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"user":"demo","email":"demo@acme.test","role":"admin"}`)
	})
	return mux
}

// ---- helpers ----

var auditClient = &http.Client{Timeout: 30 * time.Second}

func apiCall(base, token, method, path string, body io.Reader) (int, []byte) {
	req, _ := http.NewRequest(method, base+path, body)
	req.URL.RawQuery = "zerqon_token=" + url.QueryEscape(token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := auditClient.Do(req)
	if err != nil {
		return 0, []byte(err.Error())
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func apiJSON(base, token, method, path string, body any) (int, map[string]any) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	}
	code, raw := apiCall(base, token, method, path, rd)
	var m map[string]any
	if len(raw) > 0 && raw[0] == '{' {
		_ = json.Unmarshal(raw, &m)
	}
	return code, m
}

type screenIssue struct {
	Screen  string   `json:"screen"`
	Kind    string   `json:"kind"`
	Details []string `json:"details"`
}

type auditReport struct {
	APIIssues  []string      `json:"api_issues,omitempty"`
	Screens    []screenIssue `json:"screens,omitempty"`
	ClickStats string        `json:"click_stats,omitempty"`
	Shots      []string      `json:"shots,omitempty"`
}

var report auditReport

// ---- audit JS: runs in the page, returns one JSON blob. No template
// literals (Go raw strings cannot carry backticks). ----

const auditJS = `(() => {
  const out = { hoverflow: [], covered: [], scrollbroken: [], spacing: [], errs: (window.__errs || []).slice(0, 10) };
  const vw = window.innerWidth, vh = window.innerHeight;
  const vis = (el) => {
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden' || cs.opacity === '0') return false;
    const r = el.getBoundingClientRect();
    return r.width > 1 && r.height > 1;
  };
  const sel = (el) => {
    let s = el.tagName.toLowerCase();
    if (el.id) return s + '#' + el.id;
    if (el.classList && el.classList.length) s += '.' + [...el.classList].slice(0, 2).join('.');
    const p = el.parentElement;
    if (p && p !== document.body) s += ' < ' + p.tagName.toLowerCase() + (p.classList.length ? '.' + [...p.classList].slice(0, 1).join('') : '');
    return s;
  };
  const all = [...document.querySelectorAll('*')];
  // 1. horizontal overflow: visible elements sticking out of the RIGHT
  // edge (leftward spill never scrolls the page in LTR — off-canvas rails
  // live there), and only when no ancestor clips them
  const clippedX = (el) => {
    for (let a = el.parentElement; a && a !== document.documentElement; a = a.parentElement) {
      const o = getComputedStyle(a).overflowX;
      if (o === 'hidden' || o === 'clip' || o === 'auto' || o === 'scroll') return true;
    }
    return false;
  };
  const seen = new Set();
  for (const el of all) {
    if (!vis(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.right > vw + 1 && !clippedX(el)) {
      const s = sel(el);
      if (seen.has(s)) continue;
      seen.add(s);
      out.hoverflow.push({ sel: s, left: Math.round(r.left), right: Math.round(r.right), vw: vw });
      if (out.hoverflow.length >= 12) break;
    }
  }
  // 2. covered controls: the element's center must resolve to itself
  // (or a descendant/ancestor) in elementFromPoint
  const clickables = [...document.querySelectorAll('button, a[href], [role=button], .tab, .pchip, .nav-item, summary, select, input[type=checkbox], input[type=radio]')];
  const cseen = new Set();
  for (const el of clickables) {
    if (el.disabled) continue;
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden') continue;
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) continue;
    if (r.bottom < 0 || r.top > vh || r.right < 0 || r.left > vw) continue;
    if (cs.pointerEvents === 'none') {
      const s = sel(el);
      if (!cseen.has(s)) { cseen.add(s); out.covered.push({ sel: s, by: '', why: 'pointer-events:none' }); }
      continue;
    }
    const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
    if (top && top !== el && !top.contains(el) && !el.contains(top)) {
      const s = sel(el);
      if (!cseen.has(s)) { cseen.add(s); out.covered.push({ sel: s, by: sel(top), why: 'center covered' }); }
    }
    if (out.covered.length >= 12) break;
  }
  // 3. scroll containers: overflowing content must actually scroll
  for (const el of all) {
    const cs = getComputedStyle(el);
    const yOK = ['auto', 'scroll', 'overlay'].includes(cs.overflowY);
    const xOK = ['auto', 'scroll', 'overlay'].includes(cs.overflowX);
    if (!yOK && !xOK) continue;
    const overY = el.scrollHeight - el.clientHeight;
    const overX = el.scrollWidth - el.clientWidth;
    if (yOK && overY > 2) {
      const prev = el.scrollTop;
      el.scrollTop = el.scrollHeight;
      const moved = el.scrollTop > prev + 1;
      el.scrollTop = prev;
      if (!moved) out.scrollbroken.push({ sel: sel(el), axis: 'y', overflow: overY });
    }
    if (xOK && overX > 2) {
      const prev = el.scrollLeft;
      el.scrollLeft = el.scrollWidth;
      const moved = el.scrollLeft > prev + 1;
      el.scrollLeft = prev;
      if (!moved) out.scrollbroken.push({ sel: sel(el), axis: 'x', overflow: overX });
    }
  }
  // 4. spacing: text must not touch or overflow a card border. Cards are
  // rounded, visibly surfaced blocks; text nodes resolve to their nearest
  // card ancestor and are measured against its inner (border-box) edge.
  // Range rects IGNORE clipping, so a negative gap on a clipped axis is
  // NOT a defect — it is content scrolled out of (or below the fold of)
  // the card's own scroll container. Only an unclipped negative gap
  // overflows; a near-zero gap touches and is flagged on any axis.
  const cards = all.filter((el) => {
    const cs = getComputedStyle(el);
    if ((parseFloat(cs.borderRadius) || 0) < 6) return false;
    const bg = cs.backgroundColor || '';
    const hasBg = bg && !bg.startsWith('rgba(0, 0, 0, 0') && bg !== 'transparent';
    if (!hasBg && cs.borderTopWidth === '0px') return false;
    const r = el.getBoundingClientRect();
    return r.width > 80 && r.height > 30;
  });
  const cardSet = new Set(cards);
  const range = document.createRange();
  const tw = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null);
  const sseen = new Set();
  let node;
  while ((node = tw.nextNode())) {
    const t = node.textContent || '';
    if (!t.trim()) continue;
    const pe = node.parentElement;
    if (!pe) continue;
    const pcs = getComputedStyle(pe);
    if (pcs.position === 'absolute' || pcs.position === 'fixed') continue; // deliberately placed badges
    let clipX = false, clipY = false;
    let a = pe, card = null, hops = 0;
    while (a && hops < 14) {
      const o = getComputedStyle(a);
      if (o.overflowX !== 'visible') clipX = true;
      if (o.overflowY !== 'visible') clipY = true;
      if (cardSet.has(a)) { card = a; break; }
      a = a.parentElement; hops++;
    }
    if (!card) continue;
    range.selectNodeContents(node);
    const tr = range.getBoundingClientRect();
    if (tr.width < 1 || tr.height < 1) continue;
    const ccs = getComputedStyle(card);
    const cr = card.getBoundingClientRect();
    const inner = {
      l: cr.left + (parseFloat(ccs.borderLeftWidth) || 0),
      r: cr.right - (parseFloat(ccs.borderRightWidth) || 0),
      t: cr.top + (parseFloat(ccs.borderTopWidth) || 0),
      b: cr.bottom - (parseFloat(ccs.borderBottomWidth) || 0),
    };
    const gaps = { left: tr.left - inner.l, right: inner.r - tr.right, top: tr.top - inner.t, bottom: inner.b - tr.bottom };
    const clippedFor = (k) => (k === 'left' || k === 'right') ? clipX : clipY;
    // a defect per side: a negative gap on an UNCLIPPED axis (text the
    // card really cannot show), or a near-zero gap on any axis (text at
    // a border, including a scroll container's first visible line).
    // Negative gaps on clipped axes are content scrolled out / below the
    // fold of the card's own scroll container — by design, not a defect.
    // So is a near-zero gap at the far edge of an axis the card genuinely
    // SCROLLS on: that is the cut line of a full-bleed scroll viewport
    // (wide tables on mobile), not text touching a border. The near edge
    // (left/top) stays a defect even when scrolling — content must start
    // inside the gutter.
    const scrollsX = card.scrollWidth - card.clientWidth > 2;
    const scrollsY = card.scrollHeight - card.clientHeight > 2;
    const defect = (k) => {
      if (gaps[k] < -0.5) return clippedFor(k) ? null : 'text overflows card';
      if (gaps[k] >= 1.5) return null;
      if (k === 'right' && scrollsX) return null;
      if (k === 'bottom' && scrollsY) return null;
      return 'text touches border';
    };
    let worst = null, why = '';
    for (const k of ['left', 'right', 'top', 'bottom']) {
      const w = defect(k);
      if (!w) continue;
      if (worst === null || gaps[k] < gaps[worst]) { worst = k; why = w; }
    }
    if (!why) continue;
    const g = Math.round(gaps[worst] * 10) / 10;
    const s = sel(card);
    const key = s + '|' + why + '|' + worst;
    if (sseen.has(key)) continue;
    sseen.add(key);
    out.spacing.push({ sel: s, side: worst, gap: g, why: why, text: t.trim().slice(0, 48) });
    if (out.spacing.length >= 14) break;
  }
  return JSON.stringify(out);
})()`

const trapJS = `(() => {
  window.__errs = window.__errs || [];
  window.addEventListener('error', (e) => { (window.__errs = window.__errs || []).push('error: ' + e.message); });
  window.addEventListener('unhandledrejection', (e) => { (window.__errs = window.__errs || []).push('promise: ' + String((e.reason && e.reason.message) || e.reason)); });
  return true;
})()`

// auditResult mirrors the JSON produced by auditJS.
type auditResult struct {
	Hoverflow []struct {
		Sel         string `json:"sel"`
		Left, Right int
		VW          int `json:"vw"`
	} `json:"hoverflow"`
	Covered []struct {
		Sel, By, Why string
	} `json:"covered"`
	Scrollbroken []struct {
		Sel, Axis string
		Overflow  int
	} `json:"scrollbroken"`
	Spacing []struct {
		Sel, Side string
		Gap       float64
		Why, Text string
	} `json:"spacing"`
	Errs []string `json:"errs"`
}

// guardedString is a mutex-guarded string for the exception listener.
type guardedString struct {
	mu sync.Mutex
	v  string
}

func (a *guardedString) set(v string) { a.mu.Lock(); a.v = v; a.mu.Unlock() }
func (a *guardedString) get() string  { a.mu.Lock(); defer a.mu.Unlock(); return a.v }

type issues = map[string]map[string][]string // screen -> kind -> details

func addIssue(iss issues, screen, kind, detail string) {
	if iss[screen] == nil {
		iss[screen] = map[string][]string{}
	}
	iss[screen][kind] = append(iss[screen][kind], detail)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

// ---- main ----

func main() {
	outDir := "audit"
	if len(os.Args) > 1 {
		outDir = os.Args[1]
	}
	staticDir := "web/dist"
	if len(os.Args) > 2 {
		staticDir = os.Args[2]
	}
	if _, err := os.Stat(filepath.Join(staticDir, "index.html")); err != nil {
		fmt.Println("no built UI at", staticDir, "- run: npm run build --prefix web")
		os.Exit(1)
	}
	_ = os.MkdirAll(outDir, 0o755)

	// 1. throwaway database — the user's real zerqon.db is never touched
	tmp, err := os.MkdirTemp("", "zerqon-audit-*")
	if err != nil {
		fmt.Println("temp:", err)
		os.Exit(1)
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	st, err := storage.OpenFile(filepath.Join(tmp, "audit.db"))
	if err != nil {
		fmt.Println("store:", err)
		os.Exit(1)
	}
	defer func() { _ = st.Close() }()

	// 2. fixture target + console server
	fixture := httptest.NewServer(fixtureMux())
	defer fixture.Close()
	token := "audit-token"
	srv := web.NewWithToken(st, staticDir, token)
	console := httptest.NewServer(srv.Handler())
	defer console.Close()
	base := console.URL
	fmt.Println("console:", base)
	fmt.Println("fixture:", fixture.URL)

	// 3. seed real data through the live API
	seed(base, token, fixture.URL)

	// 4. browser audit
	iss := browserAudit(base, token, outDir)

	// 5. API smoke over the GET endpoints the UI reads (server still up)
	smokeAPI(base, token)

	// 6. report
	finish(outDir, iss)
}

func seed(base, token, fixture string) {
	code, m := apiJSON(base, token, "POST", "/api/workspaces", map[string]any{
		"name": "Audit Range", "scope_doc": "local fixture only", "asset_context": "demo target, no real users",
	})
	fmt.Println("seed workspace:", code)
	wsID, _ := m["id"].(string)

	// scan 1: analyst — real findings for the findings/compare/brain screens
	scan1 := startAndWait(base, token, fixture, "analyst")
	// scan 2: recon — the second run the compare screen needs
	seedRecon(base, token, fixture)

	// triage one finding of scan 1 so chips/state render
	if scan1 != "" {
		code, raw := apiCall(base, token, "GET", "/api/scans/"+scan1+"/findings", nil)
		if code == 200 {
			var fs []struct {
				Fingerprint string `json:"fingerprint"`
			}
			if json.Unmarshal(raw, &fs) == nil && len(fs) > 0 {
				c2, _ := apiJSON(base, token, "POST", "/api/triage", map[string]any{
					"fingerprint": fs[0].Fingerprint, "status": "confirmed", "note": "audit seed",
				})
				fmt.Println("seed triage:", c2)
				c3, _ := apiJSON(base, token, "POST", "/api/scans/"+scan1+"/notes", map[string]any{
					"body": "audit seed note: evidence reviewed end to end",
				})
				fmt.Println("seed scan note:", c3)
			}
		}
	}
	// workspace note (export screen "assessment notes")
	if wsID != "" {
		c4, _ := apiJSON(base, token, "POST", "/api/workspaces/"+wsID+"/notes", map[string]any{
			"body": "audit seed: rate limit confirmed on the fixture login",
		})
		fmt.Println("seed ws note:", c4)
	}
	// queue item (badge + queue list)
	c5, _ := apiJSON(base, token, "POST", "/api/queue", map[string]any{
		"target": fixture, "mission": "analyst", "permission": true,
	})
	fmt.Println("seed queue:", c5)
	// repeater tabs (workbench content)
	for _, t := range []map[string]any{
		{"workspace_id": "default", "name": "admin bypass", "method": "GET", "url": fixture + "/admin", "headers": "{\"X-Forwarded-For\":\"127.0.0.1\"}", "body": ""},
		{"workspace_id": "default", "name": "login POST", "method": "POST", "url": fixture + "/login", "headers": "{\"Content-Type\":\"application/x-www-form-urlencoded\"}", "body": "user=a&pass=b"},
	} {
		c6, _ := apiJSON(base, token, "POST", "/api/repeater/tabs", t)
		fmt.Println("seed repeater tab:", c6)
	}
	// scraper run (real crawl of the fixture)
	c7, _ := apiJSON(base, token, "POST", "/api/scrape", map[string]any{
		"target": fixture, "workspace_id": "default", "max_pages": 8, "raw_html": true, "probe_apis": true, "rate": 20,
	})
	fmt.Println("seed scrape:", c7)
	if c7 < 300 {
		waitScrape(base, token)
	}
}

func waitScrape(base, token string) {
	for i := 0; i < 60; i++ {
		time.Sleep(500 * time.Millisecond)
		_, raw := apiCall(base, token, "GET", "/api/scrapes", nil)
		var rows []map[string]any
		if json.Unmarshal(raw, &rows) != nil {
			continue
		}
		done := true
		for _, r := range rows {
			if s, _ := r["status"].(string); s == "running" || s == "pending" {
				done = false
			}
		}
		if done && len(rows) > 0 {
			fmt.Println("seed scrape: done")
			return
		}
	}
	fmt.Println("seed scrape: still running after 30s - continuing")
}

// seedRecon starts the recon run the compare screen needs, but does NOT
// wait indefinitely: recon wave 0 legitimately calls third-party OSINT
// (crt.sh, wayback) and a DNS brute that can stall minutes on a dev
// machine. After a short window the scan is stopped via the API — a
// stopped scan keeps everything it already gathered, and the browser
// pass must audit a QUIESCENT database, not chase a live scan's SSE
// events.
func seedRecon(base, token, fixture string) {
	code, m := apiJSON(base, token, "POST", "/api/scans", map[string]any{
		"target": fixture, "mission": "recon", "permission": true, "rate": 50,
	})
	if code >= 300 {
		fmt.Println("seed scan recon FAILED:", code)
		return
	}
	id, _ := m["scan_id"].(string)
	if id == "" {
		id, _ = m["id"].(string)
	}
	fmt.Println("seed scan recon started:", id)
	terminal := func() string {
		_, s := apiJSON(base, token, "GET", "/api/scans/"+id, nil)
		scan, _ := s["scan"].(map[string]any)
		st, _ := scan["status"].(string)
		return st
	}
	for i := 0; i < 90; i++ { // 45s: enough for crawl/tech/ports/brain even when OSINT hangs
		time.Sleep(500 * time.Millisecond)
		if st := terminal(); st == "completed" || st == "failed" || st == "stopped" {
			fmt.Println("seed scan recon", st)
			return
		}
	}
	if c2, _ := apiJSON(base, token, "POST", "/api/scans/"+id+"/stop", nil); c2 >= 300 {
		fmt.Println("seed scan recon stop FAILED:", c2)
		return
	}
	for i := 0; i < 10; i++ { // settle: never audit against a running scan
		time.Sleep(500 * time.Millisecond)
		if st := terminal(); st != "running" && st != "pending" {
			fmt.Println("seed scan recon stopped:", st)
			return
		}
	}
	fmt.Println("seed scan recon: still not terminal after stop - continuing")
}

func startAndWait(base, token, fixture, mission string) string {
	code, m := apiJSON(base, token, "POST", "/api/scans", map[string]any{
		"target": fixture, "mission": mission, "permission": true, "rate": 50,
	})
	if code >= 300 {
		fmt.Println("seed scan", mission, "FAILED:", code)
		return ""
	}
	id, _ := m["scan_id"].(string) // POST /api/scans answers {"scan_id": ...}
	if id == "" {
		id, _ = m["id"].(string)
	}
	fmt.Println("seed scan", mission, "started:", id)
	for i := 0; i < 240; i++ {
		time.Sleep(500 * time.Millisecond)
		_, s := apiJSON(base, token, "GET", "/api/scans/"+id, nil)
		scan, _ := s["scan"].(map[string]any)
		status, _ := scan["status"].(string)
		if status == "completed" || status == "failed" || status == "stopped" {
			fmt.Println("seed scan", mission, status)
			return id
		}
	}
	fmt.Println("seed scan", mission, "timed out")
	return id
}

// ---- browser pass ----

func screensList(scanID string) []struct{ name, hash string } {
	return []struct{ name, hash string }{
		{"landing", ""},
		{"dashboard", "#/dashboard"},
		{"scan", "#/scan"},
		{"workspaces", "#/workspaces"},
		{"history", "#/history"},
		{"modules", "#/modules"},
		{"templates", "#/templates"},
		{"settings", "#/settings"},
		{"reasoning", "#/reasoning"},
		{"target", "#/target"},
		{"brain", "#/brain"},
		{"extracted", "#/extracted"},
		{"scraper", "#/scraper"},
		{"repeater", "#/repeater"},
		{"compare", "#/compare"},
		{"export", "#/export"},
		{"findings", "#/findings/" + scanID},
	}
}

func screenURL(base string, s struct{ name, hash string }) string {
	if s.hash == "" {
		return base + "/"
	}
	return base + "/" + s.hash
}

func browserAudit(base, token, outDir string) issues {
	// audit the findings screen against the scan with the MOST findings
	// (a recon run completes with zero, which would audit only the empty
	// state and never open the evidence drawer)
	scanID := ""
	_, raw := apiCall(base, token, "GET", "/api/scans", nil)
	var scans []map[string]any
	if json.Unmarshal(raw, &scans) == nil {
		best := -1
		for _, s := range scans {
			if st, _ := s["status"].(string); st != "completed" {
				continue
			}
			id, _ := s["id"].(string)
			if id == "" {
				continue
			}
			n := 0
			if cnt, ok := s["counts"].(map[string]any); ok {
				if f, ok := cnt["findings"].(float64); ok {
					n = int(f)
				}
			}
			if n == 0 {
				_, fraw := apiCall(base, token, "GET", "/api/scans/"+id+"/findings", nil)
				var fs []map[string]any
				if json.Unmarshal(fraw, &fs) == nil {
					n = len(fs)
				}
			}
			if n > best {
				best = n
				scanID = id
			}
		}
	}

	ctx, cancel := chromedp.NewExecAllocator(context.Background(),
		append(chromedp.DefaultExecAllocatorOptions[:],
			chromedp.Flag("headless", true),
			chromedp.Flag("disable-gpu", true),
		)...)
	defer cancel()
	bctx, bcancel := chromedp.NewContext(ctx)
	defer bcancel()
	bctx, timeout := context.WithTimeout(bctx, 15*time.Minute)
	defer timeout()

	// collect runtime exceptions across every page
	var excMu sync.Mutex
	exc := &guardedString{}
	exceptions := map[string][]string{}
	_ = chromedp.Listen(bctx, func(ev any) {
		if e, ok := ev.(*runtime.EventExceptionThrown); ok && e.ExceptionDetails != nil {
			txt := ""
			if e.ExceptionDetails.Exception != nil {
				txt = e.ExceptionDetails.Exception.Description
			}
			if txt == "" {
				txt = e.ExceptionDetails.Text
			}
			excMu.Lock()
			exceptions[exc.get()] = append(exceptions[exc.get()], txt)
			excMu.Unlock()
		}
	})

	iss := issues{}
	if _, err := chromedp.Run(bctx, chromedp.EmulateViewport(1600, 900)); err != nil {
		addIssue(iss, "setup", "viewport", err.Error())
		return iss
	}

	auditScreen := func(screen, u string, drawer bool) {
		exc.set(screen)
		excMu.Lock()
		exceptions[screen] = nil
		excMu.Unlock()
		if _, err := chromedp.Run(bctx, chromedp.Steps(
			chromedp.Navigate(u),
			chromedp.Sleep(1100*time.Millisecond),
		)); err != nil {
			addIssue(iss, screen, "nav", err.Error())
			return
		}
		if _, err := chromedp.Run(bctx, chromedp.Evaluate[any](trapJS)); err != nil {
			addIssue(iss, screen, "trap", err.Error())
		}
		if drawer {
			// findings: open the evidence drawer (first clickable row) so its
			// layout is audited too
			if _, err := chromedp.Run(bctx, chromedp.Evaluate[string](
				`(() => { const r = document.querySelector('tr.clickable'); if (r) { r.click(); return 'opened'; } return 'no-row'; })()`)); err != nil {
				addIssue(iss, screen, "drawer", err.Error())
			} else {
				_, _ = chromedp.Run(bctx, chromedp.Sleep(700*time.Millisecond))
			}
		}
		raw, err := chromedp.Run(bctx, chromedp.Evaluate[string](auditJS))
		if err != nil {
			addIssue(iss, screen, "audit-js", err.Error())
			return
		}
		var res auditResult
		if err := json.Unmarshal([]byte(raw), &res); err != nil {
			addIssue(iss, screen, "audit-json", err.Error()+" raw="+firstLine(raw))
			return
		}
		excMu.Lock()
		for _, e := range exceptions[screen] {
			res.Errs = append(res.Errs, "exception: "+firstLine(e))
		}
		excMu.Unlock()
		for _, h := range res.Hoverflow {
			addIssue(iss, screen, "horizontal-overflow", fmt.Sprintf("%s spans %d..%d (viewport %d)", h.Sel, h.Left, h.Right, h.VW))
		}
		for _, c := range res.Covered {
			by := ""
			if c.By != "" {
				by = " by " + c.By
			}
			addIssue(iss, screen, "covered-clickable", c.Sel+" - "+c.Why+by)
		}
		for _, s := range res.Scrollbroken {
			addIssue(iss, screen, "scroll-broken", fmt.Sprintf("%s axis %s overflows %dpx but cannot scroll", s.Sel, s.Axis, s.Overflow))
		}
		for _, s := range res.Spacing {
			addIssue(iss, screen, "spacing", fmt.Sprintf("%s: %s (gap %.1fpx %s) text=%q", s.Sel, s.Why, s.Gap, s.Side, s.Text))
		}
		for _, e := range res.Errs {
			addIssue(iss, screen, "js-error", e)
		}
		if shot, err := chromedp.Run(bctx, chromedp.FullScreenshot(100)); err == nil {
			name := filepath.Join(outDir, fmt.Sprintf("desktop-%s.png", screen))
			_ = os.WriteFile(name, shot, 0o644)
			report.Shots = append(report.Shots, name)
		}
		if drawer {
			// close via the drawer's Escape handler
			_, _ = chromedp.Run(bctx, chromedp.Evaluate[any](`(() => { document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })); window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })); return true; })()`))
			_, _ = chromedp.Run(bctx, chromedp.Sleep(300*time.Millisecond))
		}
	}

	for _, s := range screensList(scanID) {
		auditScreen(s.name, screenURL(base, s), s.name == "findings")
	}

	// ---- interaction pass (desktop): click every visible, safe control ----
	clickPass(bctx, base, scanID, iss)

	// ---- mobile pass: layout-only audit on a phone viewport ----
	if _, err := chromedp.Run(bctx, chromedp.EmulateViewport(390, 844)); err != nil {
		addIssue(iss, "setup", "viewport-mobile", err.Error())
		return iss
	}
	for _, s := range screensList(scanID) {
		name := "mobile-" + s.name
		exc.set(name)
		excMu.Lock()
		exceptions[name] = nil
		excMu.Unlock()
		u := screenURL(base, s)
		if _, err := chromedp.Run(bctx, chromedp.Steps(chromedp.Navigate(u), chromedp.Sleep(1100*time.Millisecond))); err != nil {
			addIssue(iss, name, "nav", err.Error())
			continue
		}
		raw, err := chromedp.Run(bctx, chromedp.Evaluate[string](auditJS))
		if err != nil {
			addIssue(iss, name, "audit-js", err.Error())
			continue
		}
		var res auditResult
		if json.Unmarshal([]byte(raw), &res) == nil {
			for _, h := range res.Hoverflow {
				addIssue(iss, name, "horizontal-overflow", fmt.Sprintf("%s spans %d..%d (viewport %d)", h.Sel, h.Left, h.Right, h.VW))
			}
			for _, sp := range res.Spacing {
				addIssue(iss, name, "spacing", fmt.Sprintf("%s: %s (gap %.1fpx %s) text=%q", sp.Sel, sp.Why, sp.Gap, sp.Side, sp.Text))
			}
			for _, e := range res.Errs {
				addIssue(iss, name, "js-error", e)
			}
		}
		if shot, err := chromedp.Run(bctx, chromedp.FullScreenshot(100)); err == nil {
			p := filepath.Join(outDir, name+".png")
			_ = os.WriteFile(p, shot, 0o644)
			report.Shots = append(report.Shots, p)
		}
	}
	return iss
}

// clickPass clicks every visible button/tab/nav whose text is not on the
// denylist (side-effectful controls are covered by Go integration tests;
// here we care that clicks never throw and never strand the UI).
func clickPass(ctx context.Context, base, scanID string, iss issues) {
	deny := regexp.MustCompile(`(?i)delete|stop|abort|kill|capture|launch|start|rerun|handoff|send|queue|export|download|install|update|save|logout|finish|confirm|ignore|fp\b|re-run`)
	clickedTotal, screensClicked := 0, 0
	for _, s := range screensList(scanID) {
		u := screenURL(base, s)
		if _, err := chromedp.Run(ctx, chromedp.Steps(chromedp.Navigate(u), chromedp.Sleep(900*time.Millisecond))); err != nil {
			continue
		}
		raw, err := chromedp.Run(ctx, chromedp.Evaluate[string](`(() => {
  const label = (e) => ((e.textContent || '') + ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.getAttribute('title') || '')).replace(/\s+/g, ' ').trim();
  const els = [...document.querySelectorAll('button:not([disabled]), .tab, .pchip, .nav-item, summary')];
  const out = [];
  for (let i = 0; i < els.length && out.length < 25; i++) {
    const e = els[i];
    const r = e.getBoundingClientRect();
    const cs = getComputedStyle(e);
    if (r.width > 1 && r.height > 1 && cs.display !== 'none' && cs.visibility !== 'hidden') {
      e.dataset.auditClick = String(i); // click by identity, not index
      out.push({ t: label(e).slice(0, 40), n: i });
    }
  }
  return JSON.stringify(out);
})()`))
		if err != nil {
			continue
		}
		var list []struct {
			Text string `json:"t"`
			N    int    `json:"n"`
		}
		if json.Unmarshal([]byte(raw), &list) != nil || len(list) == 0 {
			continue
		}
		clicked := 0
		for _, item := range list {
			if clicked >= 20 {
				break
			}
			// the denylist must see the FULL accessible label: icon-only
			// controls (trash / stop squares) carry their meaning in
			// aria-label, and an unlabeled control is exactly where a
			// destructive action hides — never click it blind
			if strings.TrimSpace(item.Text) == "" || deny.MatchString(item.Text) {
				continue
			}
			clicked++
			clickedTotal++
			clickRes, err := chromedp.Run(ctx, chromedp.Evaluate[string](fmt.Sprintf(`(() => {
  const e = document.querySelector('[data-audit-click="%d"]');
  if (!e) return 'gone';
  try { e.click(); return 'ok'; } catch (err) { return 'throw: ' + err.message; }
})()`, item.N)))
			if err != nil {
				continue
			}
			if strings.HasPrefix(clickRes, "throw") {
				addIssue(iss, s.name, "click-throws", fmt.Sprintf("%q: %s", item.Text, clickRes))
			}
			_, _ = chromedp.Run(ctx, chromedp.Sleep(420*time.Millisecond))
			// collect new JS errors + detect a stranded scroll lock
			state, _ := chromedp.Run(ctx, chromedp.Evaluate[string](`JSON.stringify({ errs: (window.__errs || []).slice(-3), locked: document.body.style.overflow === 'hidden' && !document.querySelector('.modal-back, .drawer') })`))
			var st struct {
				Errs   []string `json:"errs"`
				Locked bool     `json:"locked"`
			}
			if json.Unmarshal([]byte(state), &st) == nil {
				for _, e := range st.Errs {
					addIssue(iss, s.name, "click-js-error", fmt.Sprintf("after %q: %s", item.Text, e))
				}
				if st.Locked {
					addIssue(iss, s.name, "stuck-state", fmt.Sprintf("after %q: body scroll locked with no modal/drawer open", item.Text))
				}
			}
			// some clicks navigate - return to the screen under test
			_, _ = chromedp.Run(ctx, chromedp.Steps(chromedp.Navigate(u), chromedp.Sleep(500*time.Millisecond)))
		}
		if clicked > 0 {
			screensClicked++
		}
	}
	report.ClickStats = fmt.Sprintf("%d clicks across %d screens", clickedTotal, screensClicked)
}

// ---- API smoke: every GET the console UI relies on ----

func smokeAPI(base, token string) {
	endpoints := []string{
		"/api/scans", "/api/stats", "/api/modules", "/api/templates",
		"/api/workspaces", "/api/queue", "/api/scrapes", "/api/repeater/tabs",
		"/api/scans/{id}", "/api/scans/{id}/findings", "/api/scans/{id}/assets",
		"/api/scans/{id}/profile", "/api/scans/{id}/reasoning", "/api/scans/{id}/notes",
		"/api/scans/{id}/report?format=md", "/api/scrapes/{sid}/harvest",
	}
	_, raw := apiCall(base, token, "GET", "/api/scans", nil)
	var scans []map[string]any
	scanID := ""
	if json.Unmarshal(raw, &scans) == nil && len(scans) > 0 {
		scanID, _ = scans[0]["id"].(string)
	}
	_, raw = apiCall(base, token, "GET", "/api/scrapes", nil)
	var scrapes []map[string]any
	scrapeID := ""
	if json.Unmarshal(raw, &scrapes) == nil && len(scrapes) > 0 {
		scrapeID, _ = scrapes[0]["id"].(string)
	}
	for _, ep := range endpoints {
		if strings.Contains(ep, "{id}") {
			if scanID == "" {
				continue
			}
			ep = strings.ReplaceAll(ep, "{id}", scanID)
		}
		if strings.Contains(ep, "{sid}") {
			if scrapeID == "" {
				continue
			}
			ep = strings.ReplaceAll(ep, "{sid}", scrapeID)
		}
		code, body := apiCall(base, token, "GET", ep, nil)
		if code != 200 {
			report.APIIssues = append(report.APIIssues, fmt.Sprintf("GET %s -> %d %s", ep, code, firstLine(string(body))))
		}
	}
}

func finish(outDir string, iss issues) {
	screens := []screenIssue{}
	for screen, kinds := range iss {
		for kind, details := range kinds {
			if len(details) > 0 {
				screens = append(screens, screenIssue{Screen: screen, Kind: kind, Details: details})
			}
		}
	}
	sort.Slice(screens, func(i, j int) bool {
		if screens[i].Screen != screens[j].Screen {
			return screens[i].Screen < screens[j].Screen
		}
		return screens[i].Kind < screens[j].Kind
	})
	report.Screens = screens

	b, _ := json.MarshalIndent(report, "", "  ")
	_ = os.WriteFile(filepath.Join(outDir, "audit-report.json"), b, 0o644)

	fmt.Println()
	fmt.Println("==== AUDIT SUMMARY ====")
	total := 0
	for _, s := range screens {
		fmt.Printf("\n[%s] %s\n", s.Screen, s.Kind)
		for _, d := range s.Details {
			fmt.Println("   -", d)
			total++
		}
	}
	for _, i := range report.APIIssues {
		fmt.Println("\n[api]", i)
		total++
	}
	fmt.Printf("\nclicks: %s\n", report.ClickStats)
	fmt.Printf("%d issue(s); screenshots in %s (%d)\n", total, outDir, len(report.Shots))
}
