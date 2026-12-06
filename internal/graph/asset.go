package graph

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// ComputeAsset turns one raw observation into the canonical asset plus its
// ancestor chain. The model/worker only ever supplies the raw string; kind,
// canonical key, parent and dedup key are derived here.
//
// The returned slice is leaf-first (`[endpoint, app, host, root]`), so the
// caller can insert it in reverse to satisfy parent references.
func ComputeAsset(companyID, raw string) ([]AssetCandidate, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("graph: empty observation")
	}

	// Bare IP.
	if ip := net.ParseIP(strings.Trim(raw, "[]")); ip != nil {
		return []AssetCandidate{candidate(companyID, core.AssetIP, ip.String(), ip.String(), "")}, nil
	}

	// URL-like: parse with a scheme so host/port/path are reliable.
	hasScheme := strings.Contains(raw, "://")
	parseable := raw
	if !hasScheme {
		parseable = "http://" + raw
	}
	u, err := url.Parse(parseable)
	if err != nil || u.Host == "" {
		// A bare domain or host:port still parses; anything else is a raw
		// label the worker should treat as a fact, not an asset.
		return nil, fmt.Errorf("graph: cannot parse asset %q", raw)
	}

	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return nil, fmt.Errorf("graph: asset %q has no host", raw)
	}
	port := u.Port()
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	defaultPort := (scheme == "https" && (port == "" || port == "443")) ||
		(scheme == "http" && (port == "" || port == "80"))
	hostPort := host
	if port != "" {
		hostPort = net.JoinHostPort(host, port)
	}

	// Build ancestors first (root -> host -> service -> app -> endpoint),
	// then return leaf-first so callers can insert in reverse.
	out := hostChain(companyID, host)
	hostAsset := out[len(out)-1]

	// Service is only interesting when the port is non-default; a service
	// with the scheme's default port would duplicate the app.
	var service *AssetCandidate
	if port != "" && !defaultPort {
		s := candidate(companyID, core.AssetService, hostPort, hostPort, hostAsset.dedup())
		service = &s
		out = append(out, s)
	}

	appKey := scheme + "://" + hostPort
	appParent := hostAsset.dedup()
	if service != nil {
		appParent = service.dedup()
	}
	app := candidate(companyID, core.AssetApp, appKey, appKey, appParent)
	out = append(out, app)

	// A path (or query) beyond the root makes this an endpoint.
	path := strings.TrimSpace(u.EscapedPath())
	if path != "" && path != "/" {
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		key := appKey + path
		out = append(out, candidate(companyID, core.AssetEndpoint, key, key, app.dedup()))
	}

	// Reverse to leaf-first.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// candidate constructs a candidate with its program-computed dedup key
// pre-filled in ParentDedupKey's sibling helper.
func candidate(companyID string, kind core.AssetKind, key, value, parentDedup string) AssetCandidate {
	return AssetCandidate{
		CompanyID:      companyID,
		Kind:           kind,
		Key:            key,
		Value:          value,
		ParentDedupKey: parentDedup,
	}
}

func (c AssetCandidate) dedup() string { return DedupKey(c.CompanyID, c.Kind, c.Key) }

// DedupKey is the program's uniqueness rule for one asset. The company
// namespace keeps two engagements from sharing assets unintentionally.
func DedupKey(companyID string, kind core.AssetKind, key string) string {
	ns := strings.TrimSpace(companyID)
	if ns == "" {
		ns = "*"
	}
	return ns + "|" + string(kind) + "|" + strings.ToLower(strings.TrimSpace(key))
}

// hostChain classifies a host as root_domain, subdomain or ip. A subdomain
// chain includes its registrable root so the caller never inserts an orphan
// child before its parent.
func hostChain(companyID, host string) []AssetCandidate {
	if ip := net.ParseIP(host); ip != nil {
		return []AssetCandidate{candidate(companyID, core.AssetIP, ip.String(), ip.String(), "")}
	}
	if isSubdomain(host) {
		root := registrableDomain(host)
		if root != "" && root != host {
			parent := candidate(companyID, core.AssetRootDomain, root, root, "")
			return []AssetCandidate{
				parent,
				candidate(companyID, core.AssetSubdomain, host, host, parent.dedup()),
			}
		}
	}
	return []AssetCandidate{candidate(companyID, core.AssetRootDomain, host, host, "")}
}

func isSubdomain(host string) bool {
	if net.ParseIP(host) != nil {
		return false
	}
	return strings.Count(host, ".") >= 2
}

// registrableDomain is a deliberately small public-suffix approximation for
// Phase 1. It covers the common two-label suffixes and defaults to the last
// two labels; a full PSL can replace it without changing callers.
func registrableDomain(host string) string {
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	last2 := strings.Join(labels[len(labels)-2:], ".")
	switch last2 {
	case "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
		"co.nz", "com.br", "co.jp", "co.kr", "com.cn", "com.sg", "com.tr",
		"co.in", "co.za", "com.mx", "com.ar":
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return last2
}

// DefaultPort reports whether scheme+port is the scheme default. Exposed for
// traffic/evidence code that needs the same canonicalization.
func DefaultPort(scheme, port string) bool {
	if port == "" {
		return true
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return false
	}
	switch strings.ToLower(scheme) {
	case "https", "wss":
		return n == 443
	case "http", "ws":
		return n == 80
	}
	return false
}
