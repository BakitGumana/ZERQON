package httpclient

// RawTCP transport (v4 G3, plan V4-23; register H-81): request smuggling
// needs byte-level control of the wire - the stdlib client refuses ambiguous
// framing BY DESIGN (that is what makes it safe). This transport is a
// deliberate, bounded exception: it speaks exactly ONE raw request per
// connection ( smuggling detection needs the *server's* interpretation of
// the ambiguity, i.e. the response to the SECOND request on the same wire),
// parses the raw response head, and never re-enters the polite-client path.
//
// Capabilities: arbitrary header sets (including duplicates the stdlib
// would merge), custom bodies with explicit lengths, ports, and both
// plaintext and TLS (skipping verification - the probe's own traffic).
// The client gains the capability; the smuggling MODULE stays a normal
// verify()-gated producer.

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/egress"
)

// RawResponse is the parsed head + raw bytes of one wire-level response.
type RawResponse struct {
	StatusLine string
	Status     int
	Headers    map[string]string
	HeaderKeys []string // in wire order (duplicates visible)
	Body       []byte
	Raw        []byte // everything received, byte-exact (evidence)
}

// SendRawOneShot dials the URL's host:port (TLS for https), writes the raw
// request bytes verbatim, reads ONE response with the given timeout, and
// returns the parsed result. No retries, no rate limiter, no stealth - the
// byte stream is the experiment.
func SendRawOneShot(ctx context.Context, rawURL string, rawRequest []byte, timeout time.Duration, tlsInsecure bool) (*RawResponse, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("rawtcp: parse: %w", err)
	}
	host := u.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		port := "80"
		if u.Scheme == "https" {
			port = "443"
		}
		host = net.JoinHostPort(host, port)
	}
	// Same guard as the pair transport: the raw URL's host is the named
	// target; a rebinding answer pointing at metadata does not dial.
	guard, gerr := egress.NewGuard()
	if gerr != nil {
		return nil, fmt.Errorf("rawtcp: egress guard: %w", gerr)
	}
	guard.TargetHost(u.Hostname())
	dialHost, dialPort, _ := net.SplitHostPort(host)
	dialAddr, gcheck := resolveAndCheck(ctx, guard, dialHost)
	if gcheck != nil {
		return nil, fmt.Errorf("rawtcp: %w", gcheck)
	}
	host = net.JoinHostPort(dialAddr, dialPort)
	dialer := &net.Dialer{Timeout: timeout}
	var conn net.Conn
	if u.Scheme == "https" {
		tlsCfg := &tls.Config{InsecureSkipVerify: tlsInsecure, ServerName: hostOfHost(host)} // probe traffic
		conn, err = tls.DialWithDialer(dialer, "tcp", host, tlsCfg)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, fmt.Errorf("rawtcp: dial: %w", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write(rawRequest); err != nil {
		return nil, fmt.Errorf("rawtcp: write: %w", err)
	}

	// read until the response head terminates, then the body (bounded)
	deadline := time.Now().Add(timeout)
	var raw []byte
	buf := make([]byte, 4096)
	headEnd := -1
	for headEnd < 0 && time.Now().Before(deadline) {
		if ctx.Err() != nil {
			break
		}
		n, rerr := conn.Read(buf)
		if n > 0 {
			raw = append(raw, buf[:n]...)
			headEnd = headEndIndex(raw)
		}
		if rerr != nil {
			break
		}
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("rawtcp: no response within %s", timeout)
	}
	return parseRawResponse(raw), nil
}

// SendRawPair writes TWO requests back-to-back on ONE connection and reads
// both responses - the core smuggling detection primitive: the attacker's
// front-end interpretation feeds request A, the back-end's feeds B. If B's
// response is not what an honest server would send, the two disagree.
func SendRawPair(ctx context.Context, rawURL string, requestA, requestB []byte, timeout time.Duration, tlsInsecure bool) (*RawResponse, *RawResponse, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, err
	}
	host := u.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		port := "80"
		if u.Scheme == "https" {
			port = "443"
		}
		host = net.JoinHostPort(host, port)
	}
	// The raw transport dials the host NIC directly - the same never-list
	// rules the proxy enforces for workers apply to what the SCANNER dials.
	// The raw URL's host is the operator's named target (private space is
	// intent); a rebinding answer pointing at metadata is not.
	guard, gerr := egress.NewGuard()
	if gerr != nil {
		return nil, nil, fmt.Errorf("rawtcp: egress guard: %w", gerr)
	}
	guard.TargetHost(u.Hostname())
	dialHost, dialPort, _ := net.SplitHostPort(host)
	dialAddr, gcheck := resolveAndCheck(ctx, guard, dialHost)
	if gcheck != nil {
		return nil, nil, fmt.Errorf("rawtcp: %w", gcheck)
	}
	host = net.JoinHostPort(dialAddr, dialPort)
	dialer := &net.Dialer{Timeout: timeout}
	var conn net.Conn
	if u.Scheme == "https" {
		conn, err = tls.DialWithDialer(dialer, "tcp", host, &tls.Config{InsecureSkipVerify: tlsInsecure, ServerName: hostOfHost(host)})
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("rawtcp: dial: %w", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write(append(append([]byte{}, requestA...), requestB...)); err != nil {
		return nil, nil, fmt.Errorf("rawtcp: write pair: %w", err)
	}

	rawA, rawB, rerr := readTwoResponses(conn, 2*timeout)
	if rerr != nil {
		return nil, nil, rerr
	}
	// rawB nil = the second response never completed - the desync timeout
	// signature, passed through as nil (not an empty parse)
	var parsedB *RawResponse
	if rawB != nil {
		parsedB = parseRawResponse(rawB)
	}
	return parseRawResponse(rawA), parsedB, nil
}

func hostOfHost(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// headEndIndex finds the \r\n\r\n boundary in the accumulated bytes.
func headEndIndex(b []byte) int {
	for i := 0; i+3 < len(b); i++ {
		if b[i] == '\r' && b[i+1] == '\n' && b[i+2] == '\r' && b[i+3] == '\n' {
			return i + 4
		}
	}
	return -1
}

// readTwoResponses accumulates wire bytes, splitting response A from B by
// A's ACTUAL length: its head-end plus its declared Content-Length (the
// correct framing - a bare second boundary would mis-split when A's body
// itself contains "\r\n\r\n"). A B that never completes normalizes to nil -
// the timeout signature the smuggling module reads.
func readTwoResponses(conn net.Conn, timeout time.Duration) ([]byte, []byte, error) {
	deadline := time.Now().Add(timeout)
	var raw []byte
	buf := make([]byte, 4096)
	headEnd := -1
	for time.Now().Before(deadline) {
		n, rerr := conn.Read(buf)
		if n > 0 {
			raw = append(raw, buf[:n]...)
			if headEnd < 0 {
				headEnd = headEndIndex(raw)
			}
			if headEnd >= 0 {
				// A's declared body length: split after head+CL
				cl := declaredContentLength(raw[:headEnd])
				total := headEnd + cl
				if len(raw) >= total {
					// A is complete; B is whatever follows
					bRaw := raw[total:]
					if bHead := headEndIndex(bRaw); bHead >= 0 && len(bRaw) >= bHead {
						b := parseRawResponse(bRaw[:bHead])
						if b.Status == 0 {
							return raw[:total], nil, nil // B head-only = timeout signature
						}
						return raw[:total], bRaw, nil
					}
					// B's head not fully arrived yet: keep reading
					if ctxErr := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); ctxErr != nil {
						break
					}
				}
			}
		}
		if rerr != nil {
			break
		}
	}
	if len(raw) == 0 {
		return nil, nil, fmt.Errorf("rawtcp: no responses within %s", timeout)
	}
	if headEnd >= 0 {
		return raw, nil, nil // A only: B never completed (timeout signature)
	}
	return nil, nil, fmt.Errorf("rawtcp: no complete response head within %s", timeout)
}

// declaredContentLength parses CL from a raw response head (0 when absent).
func declaredContentLength(head []byte) int {
	lines := strings.Split(string(head), "\r\n")
	for _, line := range lines[1:] {
		if i := strings.Index(line, ":"); i > 0 {
			if strings.EqualFold(strings.TrimSpace(line[:i]), "content-length") {
				var n int
				if _, err := fmt.Sscanf(strings.TrimSpace(line[i+1:]), "%d", &n); err == nil {
					return n
				}
			}
		}
	}
	return 0
}

// parseRawResponse splits the status line and headers (wire order kept).
func parseRawResponse(raw []byte) *RawResponse {
	out := &RawResponse{Headers: map[string]string{}}
	head, body := raw, []byte{}
	if i := headEndIndex(raw); i >= 0 {
		head, body = raw[:i], raw[i:]
	}
	lines := strings.Split(string(head), "\r\n")
	if len(lines) > 0 {
		out.StatusLine = lines[0]
		if strings.HasPrefix(lines[0], "HTTP/") {
			parts := strings.SplitN(lines[0], " ", 3)
			if len(parts) >= 2 {
				_, _ = fmt.Sscanf(parts[1], "%d", &out.Status)
			}
		}
	}
	for _, line := range lines[1:] {
		if i := strings.Index(line, ":"); i > 0 {
			k := strings.TrimSpace(line[:i])
			v := strings.TrimSpace(line[i+1:])
			out.HeaderKeys = append(out.HeaderKeys, k)
			if _, dup := out.Headers[k]; !dup {
				out.Headers[k] = v
			}
		}
	}
	out.Body = body
	out.Raw = raw
	return out
}

var _ = core.EventCandidate // parity: the raw transport stays evidence-shaped
