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
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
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

// SetOrigin replaces the guessed scheme and authority with those of the
// exchange's recorded URL. A Host header that differs from the dialed host
// (virtual hosts, host-header attacks) is kept as an explicit header.
func (r *Request) SetOrigin(recordedURL string) error {
	scheme, authority, _, err := splitURL(recordedURL)
	if err != nil {
		return err
	}
	_, host, path, err := splitURL(r.URL)
	if err != nil {
		return err
	}
	if !strings.EqualFold(host, authority) {
		r.Headers = append([]Header{{Name: "Host", Value: host}}, r.Headers...)
	}
	r.URL = scheme + "://" + authority + path
	return nil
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

// plainMethod matches methods that need no shell quoting. Everything in a
// captured request is untrusted, the method included.
var plainMethod = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)

// Curl renders a curl one-liner: method, url, wire-order headers, body.
func Curl(req *Request) string {
	var b strings.Builder
	method := req.Method
	if !plainMethod.MatchString(method) {
		method = shellQuote(method)
	}
	fmt.Fprintf(&b, "curl -sS --globoff --path-as-is -X %s %s", method, shellQuote(req.URL))
	for _, h := range req.Headers {
		if strings.HasPrefix(h.Name, "@") {
			continue // curl reads "-H @file" from disk
		}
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

// pyBytes renders s as a Python bytes literal, byte for byte.
func pyBytes(s string) string {
	var b strings.Builder
	b.WriteString(`b"`)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' || c == '"':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\n':
			b.WriteString(`\n`)
		case c < 0x20 || c > 0x7e:
			fmt.Fprintf(&b, `\x%02x`, c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteString(`"`)
	return b.String()
}

// Python renders a raw-socket reproducer: byte-level control, no client
// that would normalize the request away.
func Python(req *Request) string {
	scheme, hostport, _, perr := splitURL(req.URL)
	if perr != nil {
		scheme, hostport = "http", "example.com"
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = strings.Trim(hostport, "[]"), "80"
		if scheme == "https" {
			port = "443"
		}
	}
	tlsOpen := ""
	if scheme == "https" {
		tlsOpen = `ctx = ssl.create_default_context()
ctx.check_hostname = False  # reproducer: self-signed targets are common
ctx.verify_mode = ssl.CERT_NONE
s = ctx.wrap_socket(s, server_hostname=host)
`
	}
	return fmt.Sprintf(`#!/usr/bin/env python3
# Raw-socket reproducer (byte-level: no client normalizes this away).
import socket, ssl

host, port = %s, %s
payload = %s
s = socket.create_connection((host, int(port)), timeout=10)
%ss.sendall(payload)
data = b""
try:
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
except socket.timeout:
    pass  # keep-alive server: print what arrived
print(data.decode(errors="replace"))
`, strconv.QuoteToASCII(host), strconv.QuoteToASCII(port), pyBytes(string(marshalRequest(req))), tlsOpen)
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

// breaksYAMLBlock reports runes that cannot sit in a YAML literal block.
func breaksYAMLBlock(r rune) bool {
	return r != '\n' && r != '\t' && !unicode.IsPrint(r)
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
	raw := strings.TrimRight(rawRequestLines(req), "\n")
	if strings.ContainsFunc(raw, breaksYAMLBlock) {
		// YAML treats a bare CR, NEL and friends as line breaks, so captured
		// bytes could end the block and add template keys. Quote instead.
		fmt.Fprintf(&b, "      - %s\n", strconv.QuoteToASCII(raw))
	} else {
		b.WriteString("      - |\n")
		for _, line := range strings.Split(raw, "\n") {
			fmt.Fprintf(&b, "        %s\n", line)
		}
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
		// The captured Content-Length would now promise bytes that never come.
		candidate.Headers = append([]Header(nil), best.Headers...)
		for i := range candidate.Headers {
			if strings.EqualFold(candidate.Headers[i].Name, "content-length") {
				candidate.Headers[i].Value = strconv.Itoa(len(candidate.Body))
			}
		}
		if ok, ferr := fire(marshalRequest(&candidate)); ferr == nil && ok {
			best = candidate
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
