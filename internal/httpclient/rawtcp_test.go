package httpclient

// v4 G3: raw-transport tests. A real TCP server speaks the desynced wire:
// response A to request A, then (only after the smuggled bytes complete)
// response B.

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSendRawOneShot(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("raw ok"))
	}))
	defer ts.Close()

	u := strings.Replace(ts.URL, "http://", "", 1)
	req := []byte("GET /x HTTP/1.1\r\nHost: " + u + "\r\nConnection: close\r\n\r\n")
	resp, err := SendRawOneShot(context.Background(), "http://"+u, req, 5*time.Second, true)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 || !strings.Contains(string(resp.Body), "raw ok") {
		t.Fatalf("status=%d body=%q", resp.Status, resp.Body)
	}
	if len(resp.HeaderKeys) == 0 {
		t.Fatal("wire-order headers missing")
	}
}

func TestSendRawPairOnHonestServer(t *testing.T) {
	// an honest server answers both requests normally (no desync)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "answer to %s", r.Method)
	}))
	defer ts.Close()

	host := strings.TrimPrefix(ts.URL, "http://")
	a := []byte("POST / HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 5\r\n\r\nzqabc")
	b := []byte("POST / HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 5\r\n\r\nzqdef")
	respA, respB, err := SendRawPair(context.Background(), ts.URL, a, b, 3*time.Second, true)
	if err != nil {
		t.Fatal(err)
	}
	if respA == nil || respB == nil {
		t.Fatalf("honest server must answer both: A=%v B=%v", respA, respB)
	}
	if !strings.Contains(string(respA.Body), "answer to POST") || !strings.Contains(string(respB.Body), "answer to POST") {
		t.Fatalf("pair responses wrong: A=%q B=%q", respA.Body, respB.Body)
	}
}

func TestSendRawPairDesyncHangs(t *testing.T) {
	// the desynced server: answers A, then holds B until the exact smuggled
	// terminator arrives - with CL.TE framing the back-end never sees it,
	// which is precisely the timeout signature the module confirms
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, aerr := l.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				// read request A's head (up to the first blank line) and a
				// bit more, then answer A only
				_, _ = r.ReadString('\n')
				for {
					line, rerr := r.ReadString('\n')
					if rerr != nil || line == "\r\n" {
						break
					}
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
				// B is NEVER answered until "zqdone" arrives
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				for {
					line, rerr := r.ReadString('\n')
					if rerr != nil {
						return
					}
					if strings.Contains(line, "zqdone") {
						_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nlate"))
						return
					}
				}
			}(conn)
		}
	}()

	a := []byte("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nq")
	b := []byte("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 6\r\n\r\nzqdoneXXX")
	respA, respB, err := SendRawPair(context.Background(), "http://"+l.Addr().String(), a, b, 1200*time.Millisecond, true)
	if err != nil {
		t.Fatal(err)
	}
	if respA == nil || respA.Status != 200 {
		t.Fatalf("response A must arrive: %+v", respA)
	}
	// desynced B: never arrives (nil) or arrives head-only with no status -
	// both normalize to the timeout signature
	if respB != nil && respB.Status != 0 {
		t.Fatalf("desynced B must NOT complete within the window (got %d %q)", respB.Status, respB.Body)
	}
}
