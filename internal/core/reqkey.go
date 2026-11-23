package core

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// RequestKey is the dedupe identity for one request candidate — the same
// format the scraper's dictionary pass and the agent's frontier both use,
// so two sources proposing the same request never double-spend a shared
// budget. Format:
//
//	METHOD|host|path|k1=v1&k2=v2   (query pairs sorted by name, then value)
func RequestKey(method, rawURL string) (string, error) {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return "", fmt.Errorf("request key: %q has no host", rawURL)
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	// trailing-slash normalization: /admin and /admin/ are one candidate
	// for dedupe purposes (servers 301 one to the other anyway)
	if trimmed := strings.TrimSuffix(path, "/"); trimmed != "" {
		path = trimmed
	}
	q := u.Query()
	names := make([]string, 0, len(q))
	for k := range q {
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	for i, k := range names {
		if i > 0 {
			b.WriteByte('&')
		}
		vs := q[k]
		sorted := append([]string(nil), vs...)
		sort.Strings(sorted)
		for _, v := range sorted {
			b.WriteString(k)
			b.WriteByte('=')
			b.WriteString(v)
		}
	}
	return m + "|" + strings.ToLower(u.Host) + "|" + path + "|" + b.String(), nil
}
