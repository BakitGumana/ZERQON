package imports

// P6: import from where the pentester already is. The campaign then starts
// from the operator's real surface instead of a bare URL. Two bounded
// formats here: pasted curl commands (browser devtools "copy as cURL" is
// where sessions and headers already live) and OpenAPI documents (the
// endpoint list the API team maintains), plus the requests of a HAR capture.
// See surface.go for the campaign-facing entry point.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// ImportedRequest is one request parsed from an imported document.
type ImportedRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	Summary string            `json:"summary,omitempty"`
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
	cmds := curlCommands(line)
	if len(cmds) == 0 {
		return nil, fmt.Errorf("imports: no url in the curl command")
	}
	return parseCurlArgs(cmds[0])
}

// curlValueFlags take a value this parser does not use; skipping the value
// keeps a proxy or referer URL from being read as the target.
var curlValueFlags = map[string]bool{
	"-x": true, "--proxy": true, "-e": true, "--referer": true, "-o": true, "--output": true,
	"-m": true, "--max-time": true, "--connect-timeout": true, "--resolve": true, "-w": true,
	"--write-out": true, "-c": true, "--cookie-jar": true, "-E": true, "--cert": true, "--key": true,
	"--cacert": true, "-F": true, "--form": true, "-T": true, "--upload-file": true, "--retry": true,
}

func parseCurlArgs(args []string) (*ImportedRequest, error) {
	req := &ImportedRequest{Method: "GET", Headers: map[string]string{}}
	explicit, asQuery := false, false
	var data []string
	for i := 1; i < len(args); i++ {
		arg := args[i]
		inline, hasInline := "", false
		if strings.HasPrefix(arg, "--") {
			arg, inline, hasInline = strings.Cut(arg, "=")
		} else if len(arg) > 2 && strings.ContainsRune("XHdbuA", rune(arg[1])) && arg[0] == '-' {
			arg, inline, hasInline = arg[:2], arg[2:], true // -XPOST
		}
		next := func() string {
			if hasInline {
				return inline
			}
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch arg {
		case "-X", "--request":
			if v := next(); v != "" {
				req.Method, explicit = strings.ToUpper(v), true
			}
		case "-H", "--header":
			if k, val, ok := strings.Cut(next(), ":"); ok {
				req.Headers[strings.TrimSpace(k)] = strings.TrimSpace(val)
			}
		case "-b", "--cookie":
			if v := next(); strings.Contains(v, "=") { // otherwise a jar file
				req.Headers["Cookie"] = v
			}
		case "-u", "--user":
			req.Headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(next()))
		case "-A", "--user-agent":
			req.Headers["User-Agent"] = next()
		case "-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json":
			data = append(data, next())
		case "-G", "--get":
			asQuery = true
		case "-I", "--head":
			req.Method, explicit = "HEAD", true
		case "--url":
			req.URL = next()
		default:
			if curlValueFlags[arg] {
				next()
			} else if !strings.HasPrefix(args[i], "-") && req.URL == "" {
				req.URL = args[i]
			}
		}
	}
	if req.URL == "" {
		return nil, fmt.Errorf("imports: no url in the curl command")
	}
	if !strings.Contains(req.URL, "://") {
		req.URL = "http://" + req.URL // curl's own default
	}
	if u, err := url.Parse(req.URL); err != nil || u.Host == "" {
		return nil, fmt.Errorf("imports: the curl command's url is not valid")
	}
	body := strings.Join(data, "&")
	switch {
	case asQuery && body != "":
		sep := "?"
		if strings.Contains(req.URL, "?") {
			sep = "&"
		}
		req.URL += sep + body
	case len(data) > 0:
		req.Body = body
		if !explicit {
			req.Method = "POST" // devtools copies POSTs as --data-raw without -X
		}
	}
	req.Raw = marshalImported(req)
	return req, nil
}

// curlCommands splits pasted shell text into argument lists, one per curl
// command: quotes (”, "", $”), backslash escapes and line continuations
// follow the shell; an unquoted newline, ; or & ends a command.
func curlCommands(s string) [][]string {
	var cmds [][]string
	var args []string
	var cur strings.Builder
	inArg := false
	endArg := func() {
		if inArg {
			args = append(args, cur.String())
		}
		cur.Reset()
		inArg = false
	}
	endCmd := func() {
		endArg()
		if len(args) > 0 && args[0] == "curl" {
			cmds = append(cmds, args)
		}
		args = nil
	}
	rs := []rune(strings.ReplaceAll(s, "\r\n", "\n"))
	for i := 0; i < len(rs); i++ {
		switch r := rs[i]; {
		case r == '\\' && i+1 < len(rs):
			i++
			if rs[i] != '\n' {
				cur.WriteRune(rs[i])
				inArg = true
			}
		case r == '\'':
			inArg = true
			for i++; i < len(rs) && rs[i] != '\''; i++ {
				cur.WriteRune(rs[i])
			}
		case r == '"':
			inArg = true
			for i++; i < len(rs) && rs[i] != '"'; i++ {
				if rs[i] == '\\' && i+1 < len(rs) && strings.ContainsRune("\"\\$`\n", rs[i+1]) {
					i++
					if rs[i] == '\n' {
						continue
					}
				}
				cur.WriteRune(rs[i])
			}
		case r == '$' && i+1 < len(rs) && rs[i+1] == '\'':
			inArg = true
			for i += 2; i < len(rs) && rs[i] != '\''; i++ {
				if rs[i] != '\\' || i+1 >= len(rs) {
					cur.WriteRune(rs[i])
					continue
				}
				i++
				width := map[rune]int{'x': 2, 'u': 4}[rs[i]]
				if width > 0 && i+width < len(rs) {
					if n, err := strconv.ParseUint(string(rs[i+1:i+1+width]), 16, 32); err == nil {
						cur.WriteRune(rune(n))
						i += width
						continue
					}
				}
				if esc, ok := map[rune]rune{'n': '\n', 'r': '\r', 't': '\t'}[rs[i]]; ok {
					cur.WriteRune(esc)
				} else {
					cur.WriteRune(rs[i])
				}
			}
		case r == ' ' || r == '\t':
			endArg()
		case r == '\n' || r == ';' || r == '&' && (i+1 == len(rs) || rs[i+1] == ' ' || rs[i+1] == '\n'):
			endCmd()
		default:
			cur.WriteRune(r)
			inArg = true
		}
	}
	endCmd()
	return cmds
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
		Host     string                                `json:"host"` // Swagger 2
		BasePath string                                `json:"basePath"`
		Paths    map[string]map[string]json.RawMessage `json:"paths"`
	}
	data, err := toJSON(data)
	if err != nil {
		return nil, fmt.Errorf("imports: parse OpenAPI: %w", err)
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
	} else if doc.Host != "" {
		base = strings.TrimSuffix("https://"+doc.Host+doc.BasePath, "/")
	} else {
		base = strings.TrimSuffix(doc.BasePath, "/")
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
	sort.Slice(out, func(i, j int) bool {
		return out[i].Path+" "+out[i].Method < out[j].Path+" "+out[j].Method
	})
	if len(out) == 0 {
		return nil, fmt.Errorf("imports: the OpenAPI document names no operations")
	}
	return out, nil
}
