package poc

// The PoC compiler (P3): every verified finding should emit a runnable
// artifact on demand - curl, a .http file, a Python raw-socket
// reproducer, a Nuclei template - compiled from the finding's OWN bound
// exchange, never hand-written prose. The differentiator is auto-minimize:
// a bounded greedy search that strips the captured request to the fewest
// bytes that still fire, so the developer gets the smallest undeniable
// reproducer with the byte count removed.

import (
	"fmt"
	"sort"
	"strings"
)

// Request is the parsed captured exchange the compiler works from.
type Request struct {
	Method  string
	URL     string
	Headers []Header // wire order preserved
	Body    string
}

// Header is one wire-order header.
type Header struct {
	Name  string
	Value string
}

// ParseRequest splits a raw HTTP request into the compiler's shape.
func ParseRequest(raw []byte) (*Request, error) {
	s := string(raw)
	headEnd := strings.Index(s, "\r\n\r\n")
	body := ""
	head := s
	if headEnd >= 0 {
		head = s[:headEnd]
		body = s[headEnd+4:]
	}
	lines := strings.Split(head, "\r\n")
	if len(lines) == 0 {
		return nil, fmt.Errorf("poc: empty request")
	}
	parts := strings.Fields(lines[0])
	if len(parts) < 2 {
		return nil, fmt.Errorf("poc: malformed request line %q", lines[0])
	}
	req := &Request{Method: parts[0], Body: body}
	path := parts[1]
	host := ""
	for _, l := range lines[1:] {
		i := strings.Index(l, ":")
		if i <= 0 {
			continue
		}
		name := strings.TrimSpace(l[:i])
		value := strings.TrimSpace(l[i+1:])
		if strings.EqualFold(name, "host") {
			host = value
			continue
		}
		req.Headers = append(req.Headers, Header{Name: name, Value: value})
	}
	if host == "" {
		return nil, fmt.Errorf("poc: no Host header - the target is unknown")
	}
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		req.URL = path
	} else {
		scheme := "http"
		if strings.HasSuffix(host, ":443") {
			scheme = "https"
		}
		req.URL = scheme + "://" + host + path
	}
	return req, nil
}

// Artifact is one compiled PoC representation.
type Artifact struct {
	Kind    string // curl | http | python | nuclei
	Content string
}

// Compile renders every representation from the captured request.
func Compile(req *Request) []Artifact {
	return []Artifact{
		{Kind: "curl", Content: Curl(req)},
		{Kind: "http", Content: HTTPFile(req)},
		{Kind: "python", Content: Python(req)},
		{Kind: "nuclei", Content: Nuclei(req)},
	}
}

// shellQuote single-quotes a value for shell use.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Curl renders a curl one-liner: method, url, wire-order headers, body.
func Curl(req *Request) string {
	var b strings.Builder
	fmt.Fprintf(&b, "curl -sS -X %s %s", req.Method, shellQuote(req.URL))
	for _, h := range req.Headers {
		fmt.Fprintf(&b, " -H %s", shellQuote(h.Name+": "+h.Value))
	}
	if req.Body != "" {
		fmt.Fprintf(&b, " --data-raw %s", shellQuote(req.Body))
	}
	b.WriteString("\n")
	return b.String()
}

// HTTPFile renders the VS Code REST Client format.
func HTTPFile(req *Request) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\n", req.Method, req.URL)
	for _, h := range req.Headers {
		fmt.Fprintf(&b, "%s: %s\n", h.Name, h.Value)
	}
	b.WriteString("\n")
	b.WriteString(req.Body)
	b.WriteString("\n")
	return b.String()
}

// Python renders a raw-socket reproducer: byte-level control, no client
// that would normalize the request away.
func Python(req *Request) string {
	var raw strings.Builder
	fmt.Fprintf(&raw, "%s %s HTTP/1.1\r\n", req.Method, requestTarget(req))
	for _, h := range req.Headers {
		fmt.Fprintf(&raw, "%s: %s\r\n", h.Name, h.Value)
	}
	raw.WriteString("\r\n")
	raw.WriteString(req.Body)
	scheme, hostport, _, perr := splitURL(req.URL)
	if perr != nil {
		scheme, hostport = "http", "example.com:80"
	}
	host, port := hostport, "80"
	if i := strings.LastIndex(hostport, ":"); i >= 0 {
		host, port = hostport[:i], hostport[i+1:]
	}
	tlsOpen := ""
	if scheme == "https" {
		tlsOpen = "    s = ssl.wrap_socket(s)\n"
	}
	return fmt.Sprintf(`#!/usr/bin/env python3
# Raw-socket reproducer (byte-level: no client normalizes this away).
import socket, ssl

host, port = %q, %q
payload = %q
s = socket.create_connection((host, int(port)), timeout=10)
%s
s.sendall(payload.encode())
data = b""
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    data += chunk
print(data.decode(errors="replace"))
`, host, port, raw.String(), tlsOpen)
}

// requestTarget renders the origin-form request target.
func requestTarget(req *Request) string {
	_, _, path, err := splitURL(req.URL)
	if err != nil || path == "" {
		return "/"
	}
	return path
}

// splitURL splits an http(s) URL: scheme, authority (host:port), path.
func splitURL(u string) (scheme, authority, path string, err error) {
	scheme, rest, ok := strings.Cut(u, "://")
	if !ok || scheme != "http" && scheme != "https" {
		return "", "", "", fmt.Errorf("poc: unsupported url %q", u)
	}
	authority = rest
	path = "/"
	if i := strings.Index(rest, "/"); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	if i := strings.Index(authority, "@"); i >= 0 {
		authority = authority[i+1:] // credentials never dial
	}
	return scheme, authority, path, nil
}

func hostOf(u string) string {
	_, authority, _, err := splitURL(u)
	if err != nil {
		return u
	}
	return authority
}

// Nuclei renders a template matching the request.
func Nuclei(req *Request) string {
	matchers := "        - status:\n            status: [200]"
	if req.Body != "" {
		matchers = "        - word:\n            words: [\"TODO-signature\"]"
	}
	var b strings.Builder
	b.WriteString("id: zerqon-poc\n")
	b.WriteString("info:\n  name: ZERQON PoC\n  severity: unknown\n  description: |\n")
	b.WriteString("    Compiled from the finding's bound exchange by zerqon poc - tune the matchers.\n")
	b.WriteString("http:\n")
	b.WriteString("  - raw:\n")
	fmt.Fprintf(&b, "      - |\n")
	for _, line := range strings.Split(strings.TrimRight(rawRequestLines(req), "\n"), "\n") {
		fmt.Fprintf(&b, "        %s\n", line)
	}
	b.WriteString(matchers + "\n")
	return b.String()
}

// rawRequestLines renders the wire request for raw-format templates.
func rawRequestLines(req *Request) string {
	var b strings.Builder
	fmt.Fprintf(&b, "@host: %s\n", hostOf(req.URL))
	fmt.Fprintf(&b, "%s %s HTTP/1.1\n", req.Method, requestTarget(req))
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "host") {
			continue
		}
		fmt.Fprintf(&b, "%s: %s\n", h.Name, h.Value)
	}
	if req.Body != "" {
		fmt.Fprintf(&b, "\n%s\n", req.Body)
	}
	return b.String()
}

// Minimize is the bounded greedy search: drop one header at a time, then
// shorten the body - each candidate is re-fired via the callback, and a
// candidate that still fires stays removed. The callback returns whether
// the request STILL TRIGGERS the finding.
func Minimize(req *Request, fire func(req []byte) (bool, error)) (*Minimized, error) {
	orig := marshalRequest(req)
	if fire == nil {
		return nil, fmt.Errorf("poc: minimize needs a fire callback")
	}
	fires, err := fire(orig)
	if err != nil {
		return nil, fmt.Errorf("poc: the original request must fire before minimizing: %w", err)
	}
	if !fires {
		return nil, fmt.Errorf("poc: the original request does not fire - nothing to minimize")
	}
	best := *req
	// Phase 1: drop headers (skip Host - the target needs it).
	var dropped []string
	kept := append([]Header(nil), best.Headers...)
	for i := len(kept) - 1; i >= 0; i-- {
		if strings.EqualFold(kept[i].Name, "host") {
			continue
		}
		candidate := best
		candidate.Headers = append(append([]Header(nil), kept[:i]...), kept[i+1:]...)
		if ok, ferr := fire(marshalRequest(&candidate)); ferr == nil && ok {
			dropped = append(dropped, kept[i].Name)
			kept = append(append([]Header(nil), kept[:i]...), kept[i+1:]...)
		}
	}
	best.Headers = kept
	// Phase 2: halve the body while it still fires (bounded).
	for len(best.Body) > 8 {
		candidate := best
		candidate.Body = best.Body[:len(best.Body)/2]
		if ok, ferr := fire(marshalRequest(&candidate)); ferr == nil && ok {
			best.Body = candidate.Body
			continue
		}
		break
	}
	min := marshalRequest(&best)
	return &Minimized{
		Original: string(orig), Minimized: string(min), RemovedBytes: len(orig) - len(min),
		DroppedHeaders: dropped, Artifacts: Compile(&best),
	}, nil
}

// Minimized is the auto-minimize outcome.
type Minimized struct {
	Original       string     `json:"original"`
	Minimized      string     `json:"minimized"`
	RemovedBytes   int        `json:"removed_bytes"`
	DroppedHeaders []string   `json:"dropped_headers,omitempty"`
	Artifacts      []Artifact `json:"-"`
}

// marshalRequest re-renders a Request back to wire form (Host first, the
// content-length the body implies, wire-order for the rest).
func marshalRequest(req *Request) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", req.Method, requestTarget(req))
	hasHost := false
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "host") {
			hasHost = true
		}
	}
	if hasHost {
		for _, h := range req.Headers {
			if strings.EqualFold(h.Name, "host") {
				fmt.Fprintf(&b, "Host: %s\r\n", h.Value)
			}
		}
	} else {
		fmt.Fprintf(&b, "Host: %s\r\n", hostOf(req.URL))
	}
	hasCL := false
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "host") {
			continue
		}
		if strings.EqualFold(h.Name, "content-length") {
			hasCL = true
		}
		fmt.Fprintf(&b, "%s: %s\r\n", h.Name, h.Value)
	}
	if !hasCL {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(req.Body))
	}
	b.WriteString("\r\n")
	b.WriteString(req.Body)
	return []byte(b.String())
}

// sortedHeaderNames is a small helper for deterministic renders.
func sortedHeaderNames(headers []Header) []string {
	names := make([]string, 0, len(headers))
	for _, h := range headers {
		names = append(names, h.Name)
	}
	sort.Strings(names)
	return names
}
