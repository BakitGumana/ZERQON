package traffic

// The recording MITM proxy (plan: :8788). HTTPS arrives as CONNECT; the
// proxy hijacks the connection, mints a leaf for the target host, speaks
// TLS as the origin, and forwards HTTP/1.1 to the real server. Plain HTTP
// arrives in absolute-form and is captured the same way. Every exchange is
// written to the traffic store.

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"
)

// Proxy is the recording proxy. Run it with http.Server{Handler: p}.
type Proxy struct {
	CA    *CA
	Store Store

	// TaskID tags every capture. In production the sandbox wires one proxy
	// per task; the console's manual browsing proxy sets a default task.
	TaskID   string
	IntentID string

	// Upstream dials the origin. Tests override its TLS config; production
	// leaves it nil (http.DefaultTransport semantics, no proxy recursion).
	Upstream http.RoundTripper

	// Timeout bounds one origin exchange (0 = 30s).
	Timeout time.Duration
}

func (p *Proxy) transport() http.RoundTripper {
	if p.Upstream != nil {
		return p.Upstream
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // never recurse into ourselves
	return tr
}

func (p *Proxy) timeout() time.Duration {
	if p.Timeout > 0 {
		return p.Timeout
	}
	return 30 * time.Second
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handlePlain(w, r)
}

// handleConnect hijacks the tunnel and speaks TLS as the origin host.
func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	leaf, err := p.CA.LeafForHost(host)
	if err != nil {
		http.Error(w, "proxy: leaf: "+err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy: connection cannot be hijacked", http.StatusInternalServerError)
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		http.Error(w, "proxy: hijack: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer func() { _ = client.Close() }()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	tlsConn := tls.Server(client, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		// HTTP/1.1 only for now: h2 needs its own multiplexed server and the
		// capture path reads one request/response pair at a time.
		NextProtos: []string{"http/1.1"},
	})
	if err := tlsConn.HandshakeContext(r.Context()); err != nil {
		return
	}
	p.serveConn(tlsConn, r.Host)
}

// serveConn reads HTTP/1.1 requests on conn (origin-form) and forwards them
// to the host the tunnel was opened for.
func (p *Proxy) serveConn(conn net.Conn, host string) {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(reader)
		if err != nil {
			return // EOF, reset, or a parse error: tunnel is done
		}
		if req.URL.Host == "" {
			req.URL.Scheme = "https"
			req.URL.Host = host
		}
		resp, _, body, ok := p.exchange(req)
		if !ok {
			return
		}
		_ = resp.Body.Close()
		if _, err := conn.Write(body); err != nil {
			return
		}
		if req.Close {
			return
		}
	}
}

// handlePlain forwards an absolute-form request over plain HTTP.
func (p *Proxy) handlePlain(w http.ResponseWriter, r *http.Request) {
	if r.URL.Host == "" {
		http.Error(w, "proxy: expected absolute-form URI", http.StatusBadRequest)
		return
	}
	resp, rawResp, _, ok := p.exchange(r)
	if !ok {
		http.Error(w, "proxy: upstream failed", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	// Replay the captured raw response so the client sees exactly what the
	// origin sent, headers included.
	wire, _, err := ResponseBody(rawResp)
	if err != nil {
		wire, _ = io.ReadAll(resp.Body)
	}
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(wire)
}

// exchange forwards one request to the origin and records both directions.
// It returns the response (body fully read), the dumped wire response, and
// the dumped wire response bytes to write back on the tunnel.
func (p *Proxy) exchange(req *http.Request) (*http.Response, []byte, []byte, bool) {
	ctx, cancel := context.WithTimeout(req.Context(), p.timeout())
	defer cancel()

	start := time.Now().UTC()
	out := req.Clone(ctx)
	out.RequestURI = "" // client requests must not carry the server form
	out.Close = false

	rawReq, err := httputil.DumpRequestOut(out, true)
	if err != nil {
		log.Printf("traffic: dump request: %v", err)
		return nil, nil, nil, false
	}

	resp, err := p.transport().RoundTrip(out)
	if err != nil {
		log.Printf("traffic: upstream %s %s: %v", req.Method, req.URL, err)
		return nil, nil, nil, false
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		log.Printf("traffic: read body %s: %v", req.URL, err)
		return nil, nil, nil, false
	}
	resp.Body = io.NopCloser(strings.NewReader(string(body)))

	rawResp, err := DumpResponseBytes(resp)
	if err != nil {
		log.Printf("traffic: dump response: %v", err)
		return nil, nil, nil, false
	}

	rec := &Record{
		TaskID:     p.TaskID,
		IntentID:   p.IntentID,
		Method:     req.Method,
		URL:        absoluteURL(req),
		Status:     resp.StatusCode,
		StartedAt:  start,
		DurationMS: time.Since(start).Milliseconds(),
	}
	p.record(rec, rawReq, rawResp)
	return resp, rawResp, rawResp, true
}

func (p *Proxy) record(rec *Record, rawReq, rawResp []byte) {
	if p.Store == nil {
		return
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("traffic: capture panic: %v", r)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := p.Store.Put(ctx, rec, rawReq, rawResp); err != nil {
			log.Printf("traffic: capture %s %s: %v", rec.Method, rec.URL, err)
		}
	}()
}

func absoluteURL(req *http.Request) string {
	if req.URL.Host != "" {
		return req.URL.String()
	}
	scheme := "http"
	if req.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + req.Host + req.URL.RequestURI()
}
