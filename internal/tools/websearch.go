package tools

// The web_search tool (roadmap phase 6): OSINT and CVE research mid-run,
// without an API key. Backend: DuckDuckGo's HTML endpoint, parsed with
// bounded regexes — deliberately simple, honestly capped at 8 results, and
// degrading to an honest error when the shape changes. RiskNetwork: it
// dials the public internet.

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// WebSearch searches the public web.
type WebSearch struct {
	Client *http.Client // nil = hardened default
}

func (w *WebSearch) Name() string { return "web_search" }
func (w *WebSearch) Risk() Risk   { return RiskNetwork }

func (w *WebSearch) Summary() string {
	return "search the public web (keyless) — CVEs, exploit techniques, product docs"
}

func (w *WebSearch) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "query":   {"type": "string"},
    "results": {"type": "integer", "description": "1-8, default 5"}
  },
  "required": ["query"]
}`)
}

type webSearchArgs struct {
	Query   string `json:"query"`
	Results int    `json:"results,omitempty"`
}

// result extraction: DDG's html endpoint renders results as
// <a class="result__a" href="...">title</a>. One bounded regex, capped.
var (
	ddgLinkRE     = regexp.MustCompile(`(?s)<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>`)
	ddgJunkRE     = regexp.MustCompile(`<[^>]+>`)
	maxResults    = 8
	searchTimeout = 15 * time.Second
)

func (w *WebSearch) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a webSearchArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("web_search: args: %w", err)
	}
	a.Query = strings.TrimSpace(a.Query)
	if a.Query == "" {
		return nil, fmt.Errorf("web_search: query is required")
	}
	k := a.Results
	if k <= 0 {
		k = 5
	}
	if k > maxResults {
		k = maxResults
	}

	client := w.Client
	if client == nil {
		client = &http.Client{Timeout: searchTimeout}
	}
	form := url.Values{"q": {a.Query}, "kl": {"wt-wt"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://html.duckduckgo.com/html/", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("web_search: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; zerqon-research/1.0)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("web_search: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("web_search: read: %w", err)
	}

	matches := ddgLinkRE.FindAllStringSubmatch(string(body), k)
	if len(matches) == 0 {
		return &Result{Summary: "no results (or page shape changed)",
			Output: []byte(fmt.Sprintf("no results parsed for %q — the search backend may have changed; refine the query or research offline", a.Query))}, nil
	}
	var b strings.Builder
	for i, m := range matches {
		title := html.UnescapeString(strings.TrimSpace(ddgJunkRE.ReplaceAllString(m[2], "")))
		link := html.UnescapeString(m[1])
		// DDG wraps outbound links: uddg=<real url> — unwrap when present.
		if i2 := strings.Index(link, "uddg="); i2 >= 0 {
			if u, err := url.QueryUnescape(link[i2+5:]); err == nil {
				link = u
			}
		}
		fmt.Fprintf(&b, "%d. %s\n   %s\n", i+1, title, link)
	}
	return &Result{
		Summary: fmt.Sprintf("%d results for %q", len(matches), a.Query),
		Output:  []byte(b.String()),
	}, nil
}
