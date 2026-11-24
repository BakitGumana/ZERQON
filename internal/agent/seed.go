package agent

// Spec import (v3 C11): OpenAPI / Postman / HAR → frontier candidates.
// Parsing is tolerant (a spec that half-parses still seeds what it can)
// and CREDENTIAL-SAFE: cookie/authorization headers are stripped from
// candidates and reported as auth hints — plaintext secrets only ever
// reach the workspace's write-only headers store when the operator opts
// in. Relative paths are joined onto the agent's target.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// credHeaderRe stores the header names that must never ride a candidate.
var credHeaders = map[string]bool{
	"cookie": true, "authorization": true, "x-api-key": true,
	"proxy-authorization": true,
}

// ParsedSpec is the outcome of one import: frontier candidates (URLs may
// be relative — the caller joins them onto the target) plus the auth
// header NAMES the spec carried (hints for the session panel).
type ParsedSpec struct {
	Candidates []Candidate
	AuthNotes  []string
}

// ParseSpec imports one spec document. format: openapi | postman | har.
func ParseSpec(format, content string) (*ParsedSpec, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	switch format {
	case "openapi":
		return parseOpenAPI(content)
	case "postman":
		return parsePostman(content)
	case "har":
		return parseHAR(content)
	default:
		return nil, fmt.Errorf("unknown spec format %q (openapi|postman|har)", format)
	}
}

// seedCandidate builds one dedup-ready candidate, joining relative paths
// onto base and stripping credential headers from the header set.
func seedCandidate(method, rawURL, reason string, headers map[string]string, base string, spec *ParsedSpec) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = "GET"
	}
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return
	}
	if base != "" && strings.HasPrefix(u, "/") {
		u = strings.TrimRight(base, "/") + u
	}
	// relative paths (no base in the spec) pass through — the agent joins
	// them onto its own target at seed time
	if _, err := url.Parse(u); err != nil {
		return
	}
	hdrs := map[string]string{}
	for k, v := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if credHeaders[lk] {
			// credential: recorded as an auth hint, never carried
			note := "header: " + strings.TrimSpace(k)
			found := false
			for _, n := range spec.AuthNotes {
				if n == note {
					found = true
				}
			}
			if !found {
				spec.AuthNotes = append(spec.AuthNotes, note)
			}
			continue
		}
		hdrs[strings.TrimSpace(k)] = v
	}
	spec.Candidates = append(spec.Candidates, Candidate{
		URL: u, Method: method, Depth: 0, Source: "spec",
		Reason: reason, Headers: hdrs,
	})
}

// parseOpenAPI walks paths × methods. server[0].url is the base when
// present; paths are otherwise joined onto the run's target by the caller.
func parseOpenAPI(content string) (*ParsedSpec, error) {
	var doc struct {
		Servers []struct {
			URL string `json:"url"`
		} `json:"servers"`
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return nil, fmt.Errorf("openapi: %w", err)
	}
	spec := &ParsedSpec{}
	base := ""
	if len(doc.Servers) > 0 {
		base = strings.TrimSpace(doc.Servers[0].URL)
	}
	for path, methods := range doc.Paths {
		for method := range methods {
			switch strings.ToLower(method) {
			case "get", "post", "put", "patch", "delete", "head", "options":
				seedCandidate(method, path, "openapi path", nil, base, spec)
			}
		}
	}
	if len(spec.Candidates) == 0 {
		return nil, fmt.Errorf("openapi: no paths found")
	}
	return spec, nil
}

// parsePostman walks a collection's item tree (one level of nesting).
func parsePostman(content string) (*ParsedSpec, error) {
	var doc struct {
		Info struct {
			Name string `json:"name"`
		} `json:"info"`
		Item []struct {
			Name string `json:"name"`
			Item []struct {
				Name     string `json:"name"`
				Request  *struct {
					Method  string `json:"method"`
					URL     json.RawMessage
					Headers []struct {
						Key   string `json:"key"`
						Value string `json:"value"`
					} `json:"header"`
				} `json:"request"`
			} `json:"item"`
			Request *struct {
				Method  string `json:"method"`
				URL     json.RawMessage
				Headers []struct {
					Key   string `json:"key"`
					Value string `json:"value"`
				} `json:"header"`
			} `json:"request"`
		} `json:"item"`
	}
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return nil, fmt.Errorf("postman: %w", err)
	}
	spec := &ParsedSpec{}
	// Postman URLs are either a raw string or a structured object
	postmanURL := func(raw json.RawMessage) string {
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			return s
		}
		var obj struct {
			Raw string `json:"raw"`
		}
		if err := json.Unmarshal(raw, &obj); err == nil {
			return obj.Raw
		}
		return ""
	}
	hdrs := func(list []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}) map[string]string {
		m := map[string]string{}
		for _, h := range list {
			m[h.Key] = h.Value
		}
		return m
	}
	for _, item := range doc.Item {
		if item.Request != nil {
			seedCandidate(item.Request.Method, postmanURL(item.Request.URL),
				"postman: "+item.Name, hdrs(item.Request.Headers), "", spec)
		}
		for _, sub := range item.Item {
			if sub.Request == nil {
				continue
			}
			seedCandidate(sub.Request.Method, postmanURL(sub.Request.URL),
				"postman: "+item.Name+"/"+sub.Name, hdrs(sub.Request.Headers), "", spec)
		}
	}
	if len(spec.Candidates) == 0 {
		return nil, fmt.Errorf("postman: no requests found")
	}
	return spec, nil
}

// parseHAR walks the captured entries. Credential headers are stripped
// into auth hints at parse time (C11 redaction contract).
func parseHAR(content string) (*ParsedSpec, error) {
	var doc struct {
		Log struct {
			Entries []struct {
				Request struct {
					Method  string `json:"method"`
					URL     string `json:"url"`
					Headers []struct {
						Name  string `json:"name"`
						Value string `json:"value"`
					} `json:"headers"`
				} `json:"request"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return nil, fmt.Errorf("har: %w", err)
	}
	spec := &ParsedSpec{}
	for _, e := range doc.Log.Entries {
		hdrs := map[string]string{}
		for _, h := range e.Request.Headers {
			hdrs[h.Name] = h.Value
		}
		seedCandidate(e.Request.Method, e.Request.URL, "har capture", hdrs, "", spec)
	}
	if len(spec.Candidates) == 0 {
		return nil, fmt.Errorf("har: no entries found")
	}
	return spec, nil
}

// TemplateCandidates converts saved Repeater templates into frontier
// candidates (C11): the operator's captured request shape, plus one
// single-parameter mutation per query param. Mutations go through the
// same signal pipeline as any other probe; credential headers are
// stripped exactly like spec imports (session is memory-only).
func TemplateCandidates(tmpls []storage.RequestTemplate) []Candidate {
	var out []Candidate
	for _, t := range tmpls {
		if strings.TrimSpace(t.URL) == "" {
			continue
		}
		hdrs := map[string]string{}
		_ = json.Unmarshal([]byte(t.HeadersJSON), &hdrs)
		clean := map[string]string{}
		for k, v := range hdrs {
			if credHeaders[strings.ToLower(strings.TrimSpace(k))] {
				continue
			}
			clean[k] = v
		}
		base := Candidate{
			URL: t.URL, Method: strings.ToUpper(t.Method), Depth: 0,
			Source: "template", Reason: "operator template: " + t.Name,
			Headers: clean,
		}
		out = append(out, base)
		out = append(out, templateMutations(base, t.Name)...)
	}
	return out
}

// maxTemplateMutations bounds the per-template expansion so a wide query
// string cannot flood the frontier in one start.
const maxTemplateMutations = 8

// templateMutations builds one variant per query parameter, mutating a
// single value at a time (all other params untouched) — the conservative
// shape the plan calls for. Keys are sorted so runs are deterministic.
func templateMutations(base Candidate, name string) []Candidate {
	u, err := url.Parse(base.URL)
	if err != nil || u.RawQuery == "" {
		return nil
	}
	values, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []Candidate
	for _, k := range keys {
		if len(out) >= maxTemplateMutations {
			break
		}
		orig := values.Get(k)
		mutated := "zqprobe"
		if orig != "" && strings.Trim(orig, "0123456789") == "" {
			mutated = "1" // numeric IDs keep their type
		}
		clone, _ := url.Parse(u.String())
		q := clone.Query()
		q.Set(k, mutated)
		clone.RawQuery = q.Encode()
		out = append(out, Candidate{
			URL: clone.String(), Method: base.Method, Depth: 0,
			Parent: base.URL, Source: "template",
			Reason: "template mutation: " + name + " [" + k + "]",
			Headers: base.Headers,
		})
	}
	return out
}

var _ = core.Scope{} // keep the core import honest for frontier handoff
