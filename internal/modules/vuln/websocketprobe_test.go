package vuln

// v4 G1: WebSocket probe tests. The test server hijacks the HTTP connection
// after a successful upgrade and speaks minimal frames - a real handshake
// over real TCP.

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func b64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func sha1Sum(s string) []byte {
	h := sha1.New()
	_, _ = h.Write([]byte(s))
	return h.Sum(nil)
}

// readClientFrame reads one masked client frame (RFC6455) from the hijacked
// connection and returns (opcode, unmasked payload).
func readClientFrame(rw *bufio.ReadWriter) (byte, []byte, error) {
	h1, err := rw.Reader.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	h2, err := rw.Reader.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	opcode := h1 & 0x0F
	masked := h2&0x80 != 0
	length := int64(h2 & 0x7F)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(rw.Reader, ext[:]); err != nil {
			return 0, nil, err
		}
		length = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(rw.Reader, ext[:]); err != nil {
			return 0, nil, err
		}
		length = int64(binary.BigEndian.Uint64(ext[:]))
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(rw.Reader, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(rw.Reader, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return opcode, payload, nil
}

// wsUpgradeHandler returns a handler that accepts WS upgrades (optionally
// from ANY origin - the vulnerable case), echoes text frames, and speaks
// the minimal handshake the coder/websocket client requires.
func wsUpgradeHandler(acceptAnyOrigin bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			w.WriteHeader(400)
			_, _ = w.Write([]byte("not a websocket"))
			return
		}
		if !acceptAnyOrigin {
			if o := r.Header.Get("Origin"); o != "" && !strings.Contains(o, "127.0.0.1") && !strings.Contains(o, "localhost") {
				w.WriteHeader(403)
				_, _ = w.Write([]byte("origin rejected"))
				return
			}
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(500)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		// minimal 101: echo the client's key back with the magic GUID suffix
		key := r.Header.Get("Sec-WebSocket-Key")
		handshake := "HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: " + acceptKey(key) + "\r\n\r\n"
		if _, err := rw.WriteString(handshake); err != nil {
			return
		}
		rw.Flush()
		// echo text frames back (server frames are unmasked)
		for {
			op, payload, rerr := readClientFrame(rw)
			if rerr != nil {
				return
			}
			if op == 8 { // close
				return
			}
			if op == 1 { // text
				if _, werr := rw.Write(append([]byte{0x81, byte(len(payload))}, payload...)); werr != nil {
					return
				}
				rw.Flush()
			}
		}
	}
}

// acceptKey computes the RFC6455 Sec-WebSocket-Accept value.
func acceptKey(key string) string {
	h := key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	return b64Std(sha1Sum(h))
}

func TestWebSocketProbeVulnerableApp(t *testing.T) {
	ts := httptest.NewServer(wsUpgradeHandler(true)) // accepts ANY origin: vulnerable
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (WebSocketProbe{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, f := range rec.all() {
		kinds[kindOf(f)] = true
	}
	if !kinds["ws-origin-validation"] {
		t.Fatalf("ws-origin-validation finding missing: %v", kinds)
	}
	if !kinds["ws-reflection"] {
		t.Fatalf("ws-reflection finding missing: %v", kinds)
	}
}

func TestWebSocketProbeHardenedOrigin(t *testing.T) {
	ts := httptest.NewServer(wsUpgradeHandler(false)) // validates Origin
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (WebSocketProbe{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	for _, f := range rec.all() {
		if kindOf(f) == "ws-origin-validation" {
			t.Fatal("origin validated - CSWSH must not fire")
		}
	}
}
