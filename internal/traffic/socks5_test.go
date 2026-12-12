package traffic

// D5: the SOCKS5 front-end. Handshake contract (greeting, CONNECT only,
// loopback clients only) plus one end-to-end tunnel: client → SOCKS5 →
// recording proxy → a plain-HTTP target, asserting the exchange landed in
// the store.

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// tlsClientOver wraps an established connection in client TLS, trusting the
// recorder's leaf by name (the CA pool would be the production path; the
// test only needs the handshake to succeed).
func tlsClientOver(c net.Conn, host string) net.Conn {
	return tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: host}) //nolint:gosec // test-only
}

func socksGreeting(w io.Writer, methods ...byte) error {
	_, err := w.Write(append([]byte{5, byte(len(methods))}, methods...))
	return err
}

func socksConnect(w io.Writer, host string, port uint16) error {
	buf := []byte{5, 1, 0, 3, byte(len(host))}
	buf = append(buf, host...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	buf = append(buf, p[:]...)
	_, err := w.Write(buf)
	return err
}

func readSOCKSReply(r *bufio.Reader) (byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(r, head); err != nil {
		return 0, err
	}
	// BND.ADDR/PORT vary by ATYP; drain conservatively.
	rest := 6
	switch head[3] {
	case 1:
		rest = 6
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return 0, err
		}
		rest = 5 + int(l[0])
	case 4:
		rest = 18
	}
	drain := make([]byte, rest)
	if _, err := io.ReadFull(r, drain); err != nil {
		return 0, err
	}
	return head[1], nil
}

func TestSOCKS5HandshakeContract(t *testing.T) {
	// A fake recorder that answers 200 to any CONNECT.
	rec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		c, _, _ := hj.Hijack()
		defer c.Close()
		c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		io.Copy(io.Discard, c)
	}))
	defer rec.Close()

	fe := &SOCKS5Frontend{Recorder: strings.TrimPrefix(rec.URL, "http://")}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go fe.Serve(ln)
	addr := ln.Addr().String()

	t.Run("no auth method supported", func(t *testing.T) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = socksGreeting(c, 0x01, 0x02) // user/pass only → refused
		reply := make([]byte, 2)
		if _, err := io.ReadFull(c, reply); err != nil {
			t.Fatal(err)
		}
		if reply[1] != 0xFF {
			t.Fatalf("method reply = %d, want 0xFF", reply[1])
		}
	})

	t.Run("BIND refused", func(t *testing.T) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = socksGreeting(c, 0x00)
		br := bufio.NewReader(c)
		if _, err := br.ReadByte(); err != nil { // VER
			t.Fatal(err)
		}
		if m, _ := br.ReadByte(); m != 0 {
			t.Fatalf("method = %d", m)
		}
		// CMD=2 (BIND) to a loopback target.
		c.Write([]byte{5, 2, 0, 1, 127, 0, 0, 1, 0, 80})
		code, err := readSOCKSReply(br)
		if err != nil {
			t.Fatal(err)
		}
		if code != 0x07 {
			t.Fatalf("BIND reply code = %d, want 0x07", code)
		}
	})
}

func TestSOCKS5TunnelCapturesThroughRecorder(t *testing.T) {
	// A plain-HTTP origin the recorder will fetch and capture.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("captured via socks5"))
	}))
	defer origin.Close()
	originHost := strings.TrimPrefix(origin.URL, "http://")

	store := NewMemoryStore()
	ca, err := LoadOrGenerate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	recorder := &Proxy{CA: ca, Store: store, TaskID: "task-socks"}
	recLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go (&http.Server{Handler: recorder}).Serve(recLn)

	fe := &SOCKS5Frontend{Recorder: recLn.Addr().String()}
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go fe.Serve(socksLn)

	// Client: SOCKS5 CONNECT to the origin, then an absolute-form GET.
	c, err := net.Dial("tcp", socksLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := socksGreeting(c, 0x00); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	if _, err := br.ReadByte(); err != nil {
		t.Fatal(err)
	}
	if m, _ := br.ReadByte(); m != 0 {
		t.Fatalf("method = %d", m)
	}
	host, portStr, _ := net.SplitHostPort(originHost)
	var port uint16
	for _, ch := range portStr {
		port = port*10 + uint16(ch-'0')
	}
	if err := socksConnect(c, host, port); err != nil {
		t.Fatal(err)
	}
	code, err := readSOCKSReply(br)
	if err != nil || code != 0 {
		t.Fatalf("connect reply code=%d err=%v", code, err)
	}
	// Through the tunnel: the recorder speaks TLS to the CLIENT — for a
	// plain-HTTP origin the client must speak HTTP inside the tunnel, but
	// the recorder's CONNECT path always wraps TLS. So this client does a
	// TLS handshake with the recorder's leaf for the origin host.
	tlsC := tlsClientOver(c, originHost)
	defer tlsC.Close()
	req := "GET http://" + originHost + "/ HTTP/1.1\r\nHost: " + originHost + "\r\nConnection: close\r\n\r\n"
	if _, err := tlsC.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	resp, err := io.ReadAll(tlsC)
	if err != nil && !strings.Contains(err.Error(), "closed") {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp), "captured via socks5") {
		t.Fatalf("tunnel response: %q", resp)
	}

	// The exchange landed in the store, attributed to the task.
	time.Sleep(200 * time.Millisecond)
	recs, _ := store.Query(context.Background(), QueryFilter{TaskID: "task-socks"})
	if len(recs) == 0 {
		t.Fatal("exchange not captured")
	}
}

func TestParseSOCKS5Target(t *testing.T) {
	got := ParseSOCKS5Target("example.com", []byte{0x00, 80})
	if got != "example.com:80" {
		t.Fatalf("target = %s", got)
	}
}
