package imports

// P6: import from where the pentester already is. The campaign then starts
// from the operator's real surface instead of a bare URL. Two bounded
// formats here: pasted curl commands (browser devtools "copy as cURL" is
// where sessions and headers already live) and OpenAPI documents (the
// endpoint list the API team maintains). HAR import exists in internal/
// traffic; Burp XML is queued.

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ImportedRequest is one request parsed from an imported document.
type ImportedRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	// Raw is the re-rendered wire-form request (ready for the traffic
	// store's Put).
	Raw []byte `json:"-"`
}

// ParseCurl parses a pasted curl command (devtools "copy as cURL" shape:
// single or double quoted args, -X method, -H headers, --data-raw/-d/--data
// body, --url). It does NOT execute anything - the command is DATA here.
func ParseCurl(line string) (*ImportedRequest, error) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "curl") {
		return nil, fmt.Errorf("imports: not a curl command")
	}
	req := &ImportedRequest{Method: "GET", Headers: map[string]string{}}
	args := splitCurlArgs(strings.TrimPrefix(line, "curl"))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		next := func() string {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		switch {
		case arg == "-X" || arg == "--request":
			if v := next(); v != "" {
				req.Method = strings.ToUpper(v)
				i++
			}
		case arg == "-H" || arg == "--header":
			v := next()
			i++
			if k, val, ok := strings.Cut(v, ":"); ok {
				req.Headers[strings.TrimSpace(k)] = strings.TrimSpace(val)
			}
		case arg == "--data-raw" || arg == "--data" || arg == "-d" || arg == "--data-binary":
			req.Body = next()
			i++
		case arg == "--url":
			req.URL = next()
			i++
		case strings.HasPrefix(arg, "http://") || strings.HasPrefix(arg, "https://"):
			req.URL = arg
		}
	}
	if req.URL == "" {
		return nil, fmt.Errorf("imports: no url in the curl command")
	}
	if req.Body != "" && req.Method == "GET" {
		req.Method = "POST" // devtools copies POSTs as --data-raw without -X
	}
	req.Raw = marshalImported(req)
	return req, nil
}

// splitCurlArgs splits the command's arguments respecting quotes (a URL or
// body with spaces stays one argument).
func splitCurlArgs(s string) []string {
	var args []string
	cur := strings.Builder{}
	inSingle, inDouble := false, false
	for _, r := range s {
		switch {
		case r == '\'' && !inDouble:
			inSingle = !inSingle
		case r == '"' && !inSingle:
			inDouble = !inDouble
		case (r == ' ' || r == '\t' || r == '\n') && !inSingle && !inDouble:
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

// marshalImported renders the request in wire form.
func marshalImported(req *ImportedRequest) []byte {
	var b strings.Builder
	target := "/"
	if u := req.URL; u != "" {
		if i := strings.Index(u, "://"); i >= 0 {
			rest := u[i+3:]
			if j := strings.Index(rest, "/"); j >= 0 {
				target = rest[j:]
			}
		}
	}
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", req.Method, target)
	for k, v := range req.Headers {
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	if req.Body != "" {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(req.Body))
	}
	b.WriteString("\r\n")
	b.WriteString(req.Body)
	return []byte(b.String())
}

// OpenAPIEndpoint is one endpoint parsed from an OpenAPI document.
type OpenAPIEndpoint struct {
	Method  string `json:"method"`
	Path    string `json:"path"`
	Summary string `json:"summary,omitempty"`
	Base    string `json:"base,omitempty"` // the doc's server URL
}

// ParseOpenAPI extracts the endpoint list (method + path) from an OpenAPI
// 3 document: paths → {get, post, put, patch, delete}. Parameters and
// request bodies are the campaign's business - the import seeds the
// SURFACE, not the attack.
func ParseOpenAPI(data []byte) ([]OpenAPIEndpoint, error) {
	var doc struct {
		Servers []struct {
			URL string `json:"url"`
		} `json:"servers"`
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("imports: parse OpenAPI: %w", err)
	}
	if len(doc.Paths) == 0 {
		return nil, fmt.Errorf("imports: the OpenAPI document has no paths")
	}
	base := ""
	if len(doc.Servers) > 0 {
		base = strings.TrimSuffix(doc.Servers[0].URL, "/")
	}
	var methods = []string{"get", "post", "put", "patch", "delete"}
	var out []OpenAPIEndpoint
	for path, ops := range doc.Paths {
		for _, m := range methods {
			if _, ok := ops[m]; !ok {
				continue
			}
			ep := OpenAPIEndpoint{Method: strings.ToUpper(m), Path: path, Base: base}
			var op struct {
				Summary string `json:"summary"`
			}
			if json.Unmarshal(ops[m], &op) == nil {
				ep.Summary = op.Summary
			}
			out = append(out, ep)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("imports: the OpenAPI document names no operations")
	}
	return out, nil
}
