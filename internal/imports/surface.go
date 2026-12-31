package imports

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Surface is what an import contributes to one campaign: endpoint lines for
// the planner and the session the capture carried. The two stay separate so
// credentials never reach a prompt.
type Surface struct {
	Endpoints []string
	Skipped   int // requests for other hosts
	Cookie    string
	Bearer    string
	Headers   map[string]string // other auth headers
}

const maxEndpoints = 200

var authHeaders = map[string]bool{
	"authorization": true, "x-api-key": true, "x-auth-token": true, "x-csrf-token": true, "x-xsrf-token": true,
}

// Load reads curl commands, an OpenAPI/Swagger document (JSON or YAML) or a
// HAR capture and keeps only what belongs to the target host.
func Load(data []byte, target string) (*Surface, error) {
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	tu, err := url.Parse(target)
	if err != nil || tu.Hostname() == "" {
		return nil, fmt.Errorf("imports: bad target %q", target)
	}
	reqs, err := parseAny(data, tu)
	if err != nil {
		return nil, err
	}
	s := &Surface{Headers: map[string]string{}}
	seen := map[string]bool{}
	for _, q := range reqs {
		u, err := url.Parse(q.URL)
		if err != nil || !strings.EqualFold(u.Hostname(), tu.Hostname()) {
			s.Skipped++
			continue
		}
		for k, v := range q.Headers {
			lk := strings.ToLower(k)
			token, isBearer := strings.CutPrefix(v, "Bearer ")
			switch {
			case lk == "cookie":
				if s.Cookie == "" {
					s.Cookie = v
				}
			case lk == "authorization" && isBearer:
				if s.Bearer == "" {
					s.Bearer = token
				}
			case authHeaders[lk] && s.Headers[lk] == "":
				s.Headers[lk] = v
			}
		}
		line := endpointLine(q, u)
		if !seen[line] && len(s.Endpoints) < maxEndpoints {
			seen[line] = true
			s.Endpoints = append(s.Endpoints, line)
		}
	}
	if len(s.Endpoints) == 0 {
		return nil, fmt.Errorf("imports: nothing in the file is for %s (%d request(s) for other hosts)", tu.Hostname(), s.Skipped)
	}
	return s, nil
}

// endpointLine names parameters but never their values: a query string can
// carry a token.
func endpointLine(q ImportedRequest, u *url.URL) string {
	line := q.Method + " " + u.Path
	if u.Path == "" {
		line += "/"
	}
	var params []string
	for k := range u.Query() {
		params = append(params, k)
	}
	if len(params) > 0 {
		sort.Strings(params)
		line += " (params: " + strings.Join(params, ", ") + ")"
	}
	if q.Summary != "" {
		line += " - " + q.Summary
	}
	line = strings.Join(strings.Fields(line), " ")
	if r := []rune(line); len(r) > 200 {
		line = string(r[:200])
	}
	return line
}

func parseAny(data []byte, target *url.URL) ([]ImportedRequest, error) {
	var out []ImportedRequest
	if text := strings.TrimSpace(string(data)); strings.HasPrefix(text, "curl") {
		for _, args := range curlCommands(text) {
			q, err := parseCurlArgs(args)
			if err != nil {
				return nil, err
			}
			out = append(out, *q)
		}
		return out, nil
	}
	j, err := toJSON(data)
	if err != nil {
		return nil, fmt.Errorf("imports: not curl commands, OpenAPI or HAR: %w", err)
	}
	var har struct {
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
	if json.Unmarshal(j, &har) == nil && len(har.Log.Entries) > 0 {
		for _, e := range har.Log.Entries {
			q := ImportedRequest{Method: e.Request.Method, URL: e.Request.URL, Headers: map[string]string{}}
			for _, h := range e.Request.Headers {
				q.Headers[h.Name] = h.Value
			}
			out = append(out, q)
		}
		return out, nil
	}
	eps, err := ParseOpenAPI(j)
	if err != nil {
		return nil, err
	}
	for _, ep := range eps {
		base := ep.Base
		if !strings.Contains(base, "://") { // relative server: the target itself
			base = target.Scheme + "://" + target.Host + "/" + strings.Trim(base, "/")
		}
		out = append(out, ImportedRequest{Method: ep.Method, Summary: ep.Summary,
			URL: strings.TrimSuffix(base, "/") + "/" + strings.TrimPrefix(ep.Path, "/")})
	}
	return out, nil
}

// toJSON returns JSON input unchanged and converts YAML.
func toJSON(data []byte) ([]byte, error) {
	if json.Valid(data) {
		return data, nil
	}
	var v any
	if err := yaml.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	if _, ok := stringKeys(v).(map[string]any); !ok {
		return nil, fmt.Errorf("the document is not an object")
	}
	return json.Marshal(stringKeys(v))
}

// stringKeys makes YAML maps with non-string keys (status codes) encodable.
func stringKeys(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k := range t {
			t[k] = stringKeys(t[k])
		}
	case map[any]any:
		m := make(map[string]any, len(t))
		for k, e := range t {
			m[fmt.Sprint(k)] = stringKeys(e)
		}
		return m
	case []any:
		for i := range t {
			t[i] = stringKeys(t[i])
		}
	}
	return v
}
