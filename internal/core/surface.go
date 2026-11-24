package core

// Injection surfaces (v4 B1, register H-11/H-25 substrate): the single
// typed vocabulary every same-shape module uses to express "where a payload
// goes and what exactly changed". Ported from Deep Eye's injection_surfaces
// shape but with struct contracts instead of dicts.
//
// The invariant that makes the differential primitive sound: a Mutation
// touches EXACTLY ONE surface - everything else in the request is
// byte-identical. AssertSingleSurfaceDiff enforces it in tests.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// Surface is one place a payload can live in a request.
type Surface int

const (
	SurfaceQuery Surface = iota
	SurfaceFormPost
	SurfaceJSONBody
	SurfacePathSegment
	SurfaceCookie
	SurfaceHeader
)

// String implements fmt.Stringer.
func (s Surface) String() string {
	switch s {
	case SurfaceQuery:
		return "query"
	case SurfaceFormPost:
		return "form-post"
	case SurfaceJSONBody:
		return "json-body"
	case SurfacePathSegment:
		return "path"
	case SurfaceCookie:
		return "cookie"
	case SurfaceHeader:
		return "header"
	default:
		return fmt.Sprintf("surface(%d)", int(s))
	}
}

// SurfaceRequest is the neutral request shape modules hand to the surface
// machinery (mirrors what the HTTP client needs to send).
type SurfaceRequest struct {
	Method      string
	URL         string            // full URL (query included)
	FormBody    string            // application/x-www-form-urlencoded body
	JSONBody    string            // application/json body
	Headers     map[string]string // request headers
}

// Mutation is one single-surface change: where, the key (when the surface
// has named slots), and the new value.
type Mutation struct {
	Surface Surface
	Key     string // query param / form field / JSON key / header / cookie name; "" for path
	Value   string
}

// ExtractSurfaces inspects a request and reports which surfaces actually
// carry injectable material - a query with no params and a POST with no body
// offer nothing. Ordered deterministically (surface enum order, then keys).
func ExtractSurfaces(req *SurfaceRequest) []Surface {
	if req == nil {
		return nil
	}
	var out []Surface
	if u, err := url.Parse(req.URL); err == nil && len(u.Query()) > 0 {
		out = append(out, SurfaceQuery)
	}
	if len(parseForm(req.FormBody)) > 0 {
		out = append(out, SurfaceFormPost)
	}
	if isJSONObject(req.JSONBody) {
		out = append(out, SurfaceJSONBody)
	}
	if len(pathSegments(req.URL)) > 0 {
		out = append(out, SurfacePathSegment)
	}
	if hasCookie(req.Headers) {
		out = append(out, SurfaceCookie)
	}
	if len(req.Headers) > 0 {
		out = append(out, SurfaceHeader)
	}
	return out
}

// SurfaceKeys names the mutable slots on one surface (sorted for stable
// iteration). For the path surface it returns the segment indexes as "0",
// "1", ... (segments after the host, excluding the file part of the last
// segment when it has an extension).
func SurfaceKeys(req *SurfaceRequest, s Surface) []string {
	switch s {
	case SurfaceQuery:
		if u, err := url.Parse(req.URL); err == nil {
			keys := make([]string, 0, len(u.Query()))
			for k := range u.Query() {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			return keys
		}
	case SurfaceFormPost:
		keys := make([]string, 0)
		for k := range parseForm(req.FormBody) {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return keys
	case SurfaceJSONBody:
		if obj, ok := decodeJSONObject(req.JSONBody); ok {
			keys := make([]string, 0, len(obj))
			for k := range obj {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			return keys
		}
	case SurfacePathSegment:
		segs := pathSegments(req.URL)
		keys := make([]string, len(segs))
		for i := range segs {
			keys[i] = fmt.Sprint(i)
		}
		return keys
	case SurfaceCookie:
		var keys []string
		for _, kv := range strings.Split(cookieHeader(req.Headers), ";") {
			if i := strings.Index(kv, "="); i > 0 {
				keys = append(keys, strings.TrimSpace(kv[:i]))
			}
		}
		sort.Strings(keys)
		return keys
	case SurfaceHeader:
		keys := make([]string, 0, len(req.Headers))
		for k := range req.Headers {
			lk := strings.ToLower(k)
			if lk == "host" || lk == "content-length" || lk == "authorization" || lk == "cookie" {
				continue // structural / credential headers are not mutation slots
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return keys
	}
	return nil
}

// Inject applies exactly one mutation to a copy of the request and returns
// the result. The source request is never modified. Everything except the
// named surface stays byte-identical.
func Inject(req *SurfaceRequest, m Mutation) *SurfaceRequest {
	out := &SurfaceRequest{
		Method:   req.Method,
		URL:      req.URL,
		FormBody: req.FormBody,
		JSONBody: req.JSONBody,
		Headers:  copyHeaders(req.Headers),
	}
	switch m.Surface {
	case SurfaceQuery:
		u, err := url.Parse(req.URL)
		if err != nil {
			return out
		}
		q := u.Query()
		q.Set(m.Key, m.Value)
		u.RawQuery = q.Encode()
		out.URL = u.String()
	case SurfaceFormPost:
		form := parseForm(req.FormBody)
		form.Set(m.Key, m.Value)
		out.FormBody = form.Encode()
	case SurfaceJSONBody:
		if obj, ok := decodeJSONObject(req.JSONBody); ok {
			// a Value that is itself valid JSON rides as-is (numbers, bools,
			// arrays, objects); anything else is a JSON string
			if json.Valid([]byte(m.Value)) && !isBareWord(m.Value) {
				var v any
				if json.Unmarshal([]byte(m.Value), &v) == nil {
					obj[m.Key] = v
				} else {
					obj[m.Key] = m.Value
				}
			} else {
				obj[m.Key] = m.Value
			}
			out.JSONBody = encodeJSONObject(obj)
		}
	case SurfacePathSegment:
		out.URL = replacePathSegment(req.URL, m.Key, m.Value)
	case SurfaceCookie:
		out.Headers["Cookie"] = replaceCookie(cookieHeader(req.Headers), m.Key, m.Value)
	case SurfaceHeader:
		out.Headers[m.Key] = m.Value
	}
	return out
}

// AssertSingleSurfaceDiff verifies the one-mutation invariant: exactly one
// surface differs between base and injected. Returns a human-readable
// complaint when violated. Used by tests AND by DifferentialProbe (a
// violated invariant means the probe result is meaningless).
func AssertSingleSurfaceDiff(base, injected *SurfaceRequest) error {
	var diffs []string
	if base.URL != injected.URL {
		diffs = append(diffs, "url")
	}
	if base.FormBody != injected.FormBody {
		diffs = append(diffs, "form-body")
	}
	if base.JSONBody != injected.JSONBody {
		diffs = append(diffs, "json-body")
	}
	for k, v := range base.Headers {
		if injected.Headers[k] != v {
			diffs = append(diffs, "header:"+k)
		}
	}
	for k, v := range injected.Headers {
		if _, ok := base.Headers[k]; !ok && v != "" {
			diffs = append(diffs, "header:"+k)
		}
	}
	if base.Method != injected.Method {
		diffs = append(diffs, "method")
	}
	if len(diffs) > 1 {
		return fmt.Errorf("mutation touched %d surfaces (%s); exactly one required", len(diffs), strings.Join(diffs, ", "))
	}
	return nil
}

// ---- helpers ----

func copyHeaders(h map[string]string) map[string]string {
	out := make(map[string]string, len(h)+1)
	for k, v := range h {
		out[k] = v
	}
	return out
}

func parseForm(body string) url.Values {
	v, err := url.ParseQuery(strings.TrimSpace(body))
	if err != nil {
		return url.Values{}
	}
	return v
}

func isJSONObject(body string) bool {
	_, ok := decodeJSONObject(body)
	return ok
}

// isBareWord rejects tokens json.Valid accepts but that are not values
// the caller meant as raw JSON (e.g. a bare "999" payload string that
// should stay a string). Only structural JSON counts as raw.
func isBareWord(s string) bool {
	if s == "" {
		return true
	}
	switch s[0] {
	case '{', '[', '"':
		return false
	}
	// numbers are meaningful raw JSON: 999 -> numeric mutation
	if strings.Trim(s, "0123456789.-+eE") == "" {
		return false
	}
	return true
}

func cookieHeader(headers map[string]string) string {
	for k, v := range headers {
		if strings.EqualFold(k, "cookie") {
			return v
		}
	}
	return ""
}

func hasCookie(headers map[string]string) bool { return cookieHeader(headers) != "" }

func pathSegments(rawURL string) []string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	p := strings.Trim(u.Path, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

func replacePathSegment(rawURL, index, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	var idx int
	if _, err := fmt.Sscanf(index, "%d", &idx); err != nil || idx < 0 {
		return rawURL
	}
	segs := pathSegments(rawURL)
	if idx >= len(segs) {
		return rawURL
	}
	segs[idx] = url.PathEscape(value)
	u.Path = "/" + strings.Join(segs, "/")
	return u.String()
}

func replaceCookie(cookie, key, value string) string {
	var out []string
	replaced := false
	for _, kv := range strings.Split(cookie, ";") {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		if i := strings.Index(kv, "="); i > 0 && strings.TrimSpace(kv[:i]) == key {
			out = append(out, key+"="+value)
			replaced = true
		} else {
			out = append(out, kv)
		}
	}
	if !replaced {
		out = append(out, key+"="+value)
	}
	return strings.Join(out, "; ")
}

// decodeJSONObject parses a flat top-level JSON object (the common API
// shape). Nested values stay as raw JSON; only top-level keys are slots.
func decodeJSONObject(body string) (map[string]any, bool) {
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
		return nil, false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

// encodeJSONObject writes the map back deterministically (sorted keys,
// compact) so a single-key mutation does not reflow unrelated whitespace.
func encodeJSONObject(obj map[string]any) string {
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		vb, err := json.Marshal(obj[k])
		if err != nil {
			vb = []byte("null")
		}
		b.Write(vb)
	}
	b.WriteByte('}')
	return b.String()
}
