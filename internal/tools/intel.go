package tools

// The intel tier (phase C of the tool-widening plan): in-process
// reconnaissance aggregators. Each takes ONE gated url (the pipeline's
// scope gate sees call.URL) and only ever fetches same-origin resources
// from it - except the OSINT pair (crt_sh, cloud_buckets), which never
// touches the target at all and therefore carries no url field.
//
// These tools are NOT the proof path: they aggregate many requests and
// none is recorded as a single exchange, so a finding still binds its
// evidence through http / the traffic tools. What they add is breadth -
// the model stops burning turns on repetitive fetch-and-regex loops.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// intelClient is the shared hardened client for the tier: a timeout, no
// cookie jar (stateless recon), and redirects followed so spec probes
// survive a trailing-slash bounce.
func intelClient() *http.Client {
	return &http.Client{Timeout: 20 * time.Second}
}

// intelFetch issues one GET with the run's session fill-in (never
// overriding explicit headers - the same rule http.go applies) and reads
// at most maxBytes.
func intelFetch(ctx context.Context, env *Env, client *http.Client, rawURL string, maxBytes int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "zerqon-intel/1.0")
	if env != nil && !env.Session.Empty() {
		sess := map[string]string{}
		env.Session.Apply(sess)
		for k, v := range sess {
			req.Header.Set(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return body, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

// sameOriginOf parses rawURL into scheme://host/ with an honest error.
func sameOriginOf(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("url must be an absolute http(s) URL")
	}
	return u, nil
}

// ---- api_spec -----------------------------------------------------------------

// APISpec probes an origin's machine-readable API surface: the common
// OpenAPI/Swagger document paths plus a GraphQL introspection probe.
type APISpec struct{}

func (APISpec) Name() string { return "api_spec" }
func (APISpec) Risk() Risk   { return RiskNetwork }
func (APISpec) Summary() string {
	return "machine-readable API surface: {\"url\":\"https://host/api\"} -> OpenAPI/Swagger endpoints + GraphQL introspection verdict (feeds dir_fuzz and sqli)"
}
func (APISpec) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"url":{"type":"string","description":"the API origin or base path; spec candidates are probed under it"}},"required":["url"]}`)
}
func (APISpec) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(raw, &a); err != nil || strings.TrimSpace(a.URL) == "" {
		return nil, fmt.Errorf("api_spec: url is required")
	}
	base, err := sameOriginOf(a.URL)
	if err != nil {
		return nil, fmt.Errorf("api_spec: %w", err)
	}
	client := intelClient()

	// Same-origin only: every candidate path hangs off the gated origin.
	candidates := []string{"/openapi.json", "/swagger.json", "/api-docs", "/openapi.json/", "/v3/api-docs", "/swagger/doc.json"}
	type spec struct {
		URL       string `json:"url"`
		Title     string `json:"title,omitempty"`
		Version   string `json:"version,omitempty"`
		Endpoints int    `json:"endpoints"`
	}
	var found *spec
	for _, path := range candidates {
		u := *base
		u.Path = strings.TrimRight(u.Path, "/") + path
		body, status, err := intelFetch(ctx, env, client, u.String(), 2<<20)
		if err != nil || status != 200 {
			continue
		}
		if !json.Valid(body) {
			continue // an SPA's index.html on a catch-all route, not a spec
		}
		var doc struct {
			Info struct {
				Title   string `json:"title"`
				Version string `json:"version"`
			} `json:"info"`
			Paths map[string]map[string]json.RawMessage `json:"paths"`
		}
		if json.Unmarshal(body, &doc) != nil || len(doc.Paths) == 0 {
			continue
		}
		found = &spec{URL: u.String(), Title: doc.Info.Title, Version: doc.Info.Version, Endpoints: len(doc.Paths)}
		break
	}

	// GraphQL introspection: one POST on the base URL. A bounced or
	// non-JSON answer reads as "not GraphQL here" - honest, not fake.
	gql := false
	gqlURL := base.String()
	q, _ := json.Marshal(map[string]string{"query": "{ __schema { queryType { name } } }"})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, gqlURL, strings.NewReader(string(q)))
	if err == nil {
		req.Header.Set("Content-Type", "application/json")
		if env != nil && !env.Session.Empty() {
			sess := map[string]string{}
			env.Session.Apply(sess)
			for k, v := range sess {
				req.Header.Set(k, v)
			}
		}
		if resp, rerr := client.Do(req); rerr == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			var gr struct {
				Data struct {
					Schema struct {
						QueryType struct {
							Name string `json:"name"`
						} `json:"queryType"`
					} `json:"__schema"`
				} `json:"data"`
			}
			if json.Unmarshal(body, &gr) == nil && gr.Data.Schema.QueryType.Name != "" {
				gql = true
			}
		}
	}

	if found == nil && !gql {
		return &Result{Summary: "no machine-readable API surface found",
			Output: []byte("No OpenAPI/Swagger document on the common paths and no GraphQL introspection at " + base.String() + ". Endpoints may still exist - use katana_crawl and dir_fuzz.")}, nil
	}
	out := map[string]any{"url": base.String(), "graphql_introspection": gql}
	if found != nil {
		out["openapi"] = found
	}
	b, _ := json.Marshal(out)
	return &Result{Summary: fmt.Sprintf("api_spec: %s", base.Hostname()), Output: b}, nil
}

// ---- js_harvest ----------------------------------------------------------------

// JSHarvest pulls a page's same-origin scripts (or one JS file) and
// regex-harvests endpoints and hardcoded secrets - the LinkFinder pass the
// model otherwise hand-rolls across a dozen eval calls.
type JSHarvest struct{}

func (JSHarvest) Name() string { return "js_harvest" }
func (JSHarvest) Risk() Risk   { return RiskNetwork }
func (JSHarvest) Summary() string {
	return "harvest endpoints and hardcoded secrets from a page's same-origin JavaScript: {\"url\":\"https://host/app\"} -> {scripts:[],endpoints:[],secrets:[{kind,value}]} (same-origin only, 15-script cap)"
}
func (JSHarvest) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"url":{"type":"string","description":"a page (its scripts are pulled) or a .js file directly"}},"required":["url"]}`)
}

// jsEndpointRe matches quoted relative/absolute paths that look like API
// routes; jsSecretRe keys on the identifier names secrets hide behind.
var (
	jsEndpointRe = regexp.MustCompile(`["'](/[a-zA-Z0-9_\-./]{2,80})["']`)
	jsSecretRe   = regexp.MustCompile(`(?i)["']([a-f0-9]{32}|(?:sk|pk)_(?:live|test)_[a-zA-Z0-9]{10,}|eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})["']`)
)

func (JSHarvest) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(raw, &a); err != nil || strings.TrimSpace(a.URL) == "" {
		return nil, fmt.Errorf("js_harvest: url is required")
	}
	base, err := sameOriginOf(a.URL)
	if err != nil {
		return nil, fmt.Errorf("js_harvest: %w", err)
	}
	client := intelClient()

	// The fetch list: the page itself first; if it is HTML, its
	// same-origin script srcs join (cap 15 - breadth, not a mirror).
	targets := []string{base.String()}
	body, status, err := intelFetch(ctx, env, client, base.String(), 2<<20)
	if err != nil {
		return nil, fmt.Errorf("js_harvest: %w", err)
	}
	text := string(body)
	if status == 200 && strings.Contains(strings.ToLower(text), "<script") {
		for _, m := range regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+)["']`).FindAllStringSubmatch(text, 40) {
			src := m[1]
			ref, err := url.Parse(src)
			if err != nil {
				continue
			}
			resolved := base.ResolveReference(ref)
			if resolved.Host != base.Host || (resolved.Scheme != "http" && resolved.Scheme != "https") {
				continue // same-origin only: the gate approved THIS origin
			}
			targets = append(targets, resolved.String())
			if len(targets) >= 16 {
				break
			}
		}
	}

	seenEndpoint := map[string]bool{}
	seenSecret := map[string]bool{}
	var endpoints, secrets []map[string]string
	for _, target := range targets {
		tbody, tstatus, terr := intelFetch(ctx, env, client, target, 2<<20)
		if terr != nil || tstatus != 200 {
			continue
		}
		for _, m := range jsEndpointRe.FindAllStringSubmatch(string(tbody), 200) {
			ep := m[1]
			if !seenEndpoint[ep] && strings.Contains(ep, "/") {
				seenEndpoint[ep] = true
				endpoints = append(endpoints, map[string]string{"path": ep})
			}
		}
		for _, m := range jsSecretRe.FindAllStringSubmatch(string(tbody), 50) {
			val := m[1]
			if !seenSecret[val] {
				seenSecret[val] = true
				kind := "jwt"
				switch {
				case strings.HasPrefix(val, "sk_"), strings.HasPrefix(val, "pk_"):
					kind = "api_key"
				case len(val) == 32:
					kind = "md5_like"
				}
				secrets = append(secrets, map[string]string{"kind": kind, "value": val})
			}
		}
		if len(endpoints) >= 200 {
			break
		}
	}
	if len(endpoints) == 0 && len(secrets) == 0 {
		return &Result{Summary: "no endpoints or secrets found",
			Output: []byte("No endpoints or secret-shaped literals harvested from " + fmt.Sprint(len(targets)) + " same-origin resource(s). SPA route data may need the browser tool (rendered DOM).")}, nil
	}
	out := map[string]any{"url": base.String(), "scripts_fetched": len(targets), "endpoints": endpoints, "secrets": secrets}
	b, _ := json.Marshal(out)
	return &Result{Summary: fmt.Sprintf("js_harvest: %d endpoint(s), %d secret-shaped literal(s)", len(endpoints), len(secrets)), Output: b}, nil
}

// ---- sec_headers ---------------------------------------------------------------

// SecHeaders audits one URL's security-response headers. The v1 modules
// scan for these offline; this is the on-demand callable with the same
// honest severity language.
type SecHeaders struct {
	// Client overrides the hardened default (tests, proxies). Nil = the
	// shared intel client, the same contract the http tool declares.
	Client *http.Client
}

func (SecHeaders) Name() string { return "sec_headers" }
func (SecHeaders) Risk() Risk   { return RiskNetwork }
func (SecHeaders) Summary() string {
	return "security-header audit of one URL: {\"url\":\"https://host\"} -> [{header,verdict,severity}] (CSP, HSTS, framing, CORS reflection, cookie flags)"
}
func (SecHeaders) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`)
}
func (s SecHeaders) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(raw, &a); err != nil || strings.TrimSpace(a.URL) == "" {
		return nil, fmt.Errorf("sec_headers: url is required")
	}
	if _, err := sameOriginOf(a.URL); err != nil {
		return nil, fmt.Errorf("sec_headers: %w", err)
	}
	client := s.Client
	if client == nil {
		client = intelClient()
	}
	// A bare GET; the audit reads headers, the body is discarded.
	resp, err := func() (*http.Response, error) {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(a.URL), nil)
		if rerr != nil {
			return nil, rerr
		}
		if env != nil && !env.Session.Empty() {
			sess := map[string]string{}
			env.Session.Apply(sess)
			for k, v := range sess {
				req.Header.Set(k, v)
			}
		}
		return client.Do(req)
	}()
	if err != nil {
		return nil, fmt.Errorf("sec_headers: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	h := resp.Header

	type finding struct {
		Header   string `json:"header"`
		Verdict  string `json:"verdict"`
		Severity string `json:"severity"`
	}
	var out []finding
	add := func(header, verdict, severity string) {
		out = append(out, finding{Header: header, Verdict: verdict, Severity: severity})
	}
	if h.Get("Content-Security-Policy") == "" {
		add("Content-Security-Policy", "missing - no script/style source restrictions", "medium")
	}
	if h.Get("Strict-Transport-Security") == "" && resp.TLS != nil {
		add("Strict-Transport-Security", "missing on an HTTPS response - downgrade and cookie-theft window open", "medium")
	}
	if h.Get("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(h.Get("Content-Security-Policy")), "frame-ancestors") {
		add("X-Frame-Options", "missing and no CSP frame-ancestors - clickjacking surface", "low")
	}
	if h.Get("X-Content-Type-Options") == "" {
		add("X-Content-Type-Options", "missing - MIME sniffing not blocked", "low")
	}
	if h.Get("Referrer-Policy") == "" {
		add("Referrer-Policy", "missing - full referrer leaks to third parties", "info")
	}
	if cors := h.Get("Access-Control-Allow-Origin"); cors != "" {
		reqOrigin := "null"
		if ro := h.Get("Origin"); ro != "" {
			reqOrigin = ro
		}
		switch {
		case cors == "*":
			if h.Get("Access-Control-Allow-Credentials") == "true" {
				add("Access-Control-Allow-Origin", "* with credentials=true - browsers reject it, but the intent is a misconfiguration", "low")
			}
		case strings.EqualFold(cors, reqOrigin):
			add("Access-Control-Allow-Origin", "reflects the request origin - check whether arbitrary origins are echoed", "medium")
		}
	}
	for _, c := range resp.Cookies() {
		if c.Secure {
			continue
		}
		add("Set-Cookie", fmt.Sprintf("cookie %q without the Secure flag", c.Name), "low")
	}
	if resp.StatusCode >= 400 {
		out = nil // an error page's headers say nothing about the app
	}
	if len(out) == 0 {
		return &Result{Summary: fmt.Sprintf("sec_headers: %d - no gaps found", resp.StatusCode),
			Output: []byte("No missing or misconfigured security headers detected in the audited set.")}, nil
	}
	b, _ := json.Marshal(out)
	return &Result{Summary: fmt.Sprintf("sec_headers: %d gap(s)", len(out)), Output: b}, nil
}

// ---- crt_sh --------------------------------------------------------------------

// CRTSh queries certificate-transparency logs for a domain's historical
// subdomains. OSINT: it never touches the target, so the schema carries no
// url field and the scope gate sees nothing to gate.
type CRTSh struct{}

func (CRTSh) Name() string { return "crt_sh" }
func (CRTSh) Risk() Risk   { return RiskNetwork }
func (CRTSh) Summary() string {
	return "certificate-transparency subdomain history (crt.sh): {\"domain\":\"example.com\"} -> string[] of observed names (OSINT - never touches the target)"
}
func (CRTSh) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"domain":{"type":"string","description":"apex domain, no scheme"}},"required":["domain"]}`)
}
func (CRTSh) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a struct {
		Domain string `json:"domain"`
	}
	if err := json.Unmarshal(raw, &a); err != nil || strings.TrimSpace(a.Domain) == "" {
		return nil, fmt.Errorf("crt_sh: domain is required")
	}
	domain := strings.TrimSuffix(strings.TrimSpace(a.Domain), ".")
	if err := ValidateArg("domain", domain); err != nil {
		return nil, err
	}
	// crt.sh rate-limits; 30s and one retry-free pass - a timeout is an
	// honest empty result, not a fake one.
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://crt.sh/?q=%25."+url.PathEscape(domain)+"&output=json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return &Result{Summary: "crt.sh unreachable", Output: []byte("crt.sh did not answer: " + err.Error() + ". sub_enum and dns_enum still cover passive enumeration.")}, nil
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != 200 {
		return &Result{Summary: fmt.Sprintf("crt.sh returned %d", resp.StatusCode),
			Output: []byte(fmt.Sprintf("crt.sh returned HTTP %d - try sub_enum instead.", resp.StatusCode))}, nil
	}
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if json.Unmarshal(body, &rows) != nil {
		return &Result{Summary: "crt.sh response unparseable", Output: body}, nil
	}
	seen := map[string]bool{}
	var names []string
	for _, r := range rows {
		for _, n := range strings.Split(strings.ReplaceAll(r.NameValue, "\r", ""), "\n") {
			n = strings.ToLower(strings.TrimSpace(n))
			if n == "" || seen[n] || n != domain && !strings.HasSuffix(n, "."+domain) {
				continue
			}
			seen[n] = true
			names = append(names, n)
			if len(names) >= 200 {
				break
			}
		}
	}
	if len(names) == 0 {
		return &Result{Summary: "no CT entries", Output: []byte("No certificate-transparency entries for " + domain + " - young domain or internal CA.")}, nil
	}
	b, _ := json.Marshal(names)
	return &Result{Summary: fmt.Sprintf("crt_sh: %d name(s)", len(names)), Output: b}, nil
}

// ---- cloud_buckets --------------------------------------------------------------

// CloudBuckets probes bucket names across the three big object stores,
// LIST-ONLY: a 200 on a listing endpoint reads "open", 403 reads
// "exists but private", 404 reads "no such bucket". It never writes - a
// canary PUT is a state change and belongs behind RiskWrite, which this
// tool deliberately is not.
type CloudBuckets struct{}

func (CloudBuckets) Name() string { return "cloud_buckets" }
func (CloudBuckets) Risk() Risk   { return RiskNetwork }
func (CloudBuckets) Summary() string {
	return "open-cloud-bucket check (list-only): {\"names\":[\"acme-backups\"]} -> per-provider verdicts (open/private/missing) for S3, GCS and Azure blobs; never writes"
}
func (CloudBuckets) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"names":{"type":"array","items":{"type":"string"},"maxItems":10,"description":"bucket names (no scheme, no dots-stripping - exact names)"}},"required":["names"]}`)
}
func (CloudBuckets) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a struct {
		Names []string `json:"names"`
	}
	if err := json.Unmarshal(raw, &a); err != nil || len(a.Names) == 0 {
		return nil, fmt.Errorf("cloud_buckets: names is required (at least one)")
	}
	if len(a.Names) > 10 {
		return nil, fmt.Errorf("cloud_buckets: 10-name cap")
	}
	client := intelClient()
	type verdict struct {
		Bucket   string `json:"bucket"`
		Provider string `json:"provider"`
		URL      string `json:"url"`
		Status   int    `json:"status"`
		Verdict  string `json:"verdict"`
	}
	var out []verdict
	for _, name := range a.Names {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			continue
		}
		if err := ValidateArg("names", name); err != nil {
			return nil, err
		}
		probes := []struct{ provider, probeURL string }{
			{"s3", "https://" + name + ".s3.amazonaws.com/"},
			{"gcs", "https://storage.googleapis.com/" + name + "/"},
			{"azure", "https://" + name + ".blob.core.windows.net/?comp=list"},
		}
		for _, p := range probes {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.probeURL, nil)
			if err != nil {
				continue
			}
			resp, err := client.Do(req)
			if err != nil {
				continue // unreachable provider: no verdict, no invention
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))
			_ = resp.Body.Close()
			v := "missing"
			switch resp.StatusCode {
			case 200:
				v = "OPEN - public listing"
			case 403:
				v = "exists, private"
			case 404:
				v = "missing"
			default:
				v = fmt.Sprintf("HTTP %d (inconclusive)", resp.StatusCode)
			}
			out = append(out, verdict{Bucket: name, Provider: p.provider, URL: p.probeURL, Status: resp.StatusCode, Verdict: v})
		}
	}
	if len(out) == 0 {
		return &Result{Summary: "no verdicts", Output: []byte("No provider answered for the given names.")}, nil
	}
	b, _ := json.Marshal(out)
	return &Result{Summary: fmt.Sprintf("cloud_buckets: %d verdict(s)", len(out)), Output: b}, nil
}
