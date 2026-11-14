package httpclient

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestRaceDialSkipsDeadAddress pins the multi-A-record fix: a dead address
// that accepts TCP but never completes a TLS handshake (observed on a real
// LMS target) must not stall the connection when a live sibling exists.
// The dead address comes FIRST, like a bad DNS round-robin order.
func TestRaceDialSkipsDeadAddress(t *testing.T) {
	// good: a real TLS server
	good := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer good.Close()

	// dead: accepts TCP and holds the socket silent
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	go func() {
		for {
			conn, err := dead.Accept()
			if err != nil {
				return
			}
			defer conn.Close() // held open, never written to
		}
	}()

	dial := func(ctx context.Context, a string) (net.Conn, error) {
		return plainTLSDial(ctx, a, "127.0.0.1", true, false)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := raceDial(ctx, []string{dead.Addr().String(), good.Listener.Addr().String()}, dial)
	if err != nil {
		t.Fatalf("raceDial should reach the live address, got: %v", err)
	}
	defer conn.Close()

	// the winner must be the good server's connection
	if tlsConn, ok := conn.(*tls.Conn); ok {
		st := tlsConn.ConnectionState()
		if !st.HandshakeComplete {
			t.Fatal("winner handshake not complete")
		}
	} else {
		t.Fatal("expected a tls.Conn from the live address")
	}
}

// TestRaceDialFailsWhenAllDead: with only a dead address the error from the
// handshake attempt must surface (bounded by ctx, not hanging forever).
func TestRaceDialFailsWhenAllDead(t *testing.T) {
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	go func() {
		for {
			conn, err := dead.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
		}
	}()

	dial := func(ctx context.Context, a string) (net.Conn, error) {
		return plainTLSDial(ctx, a, "127.0.0.1", true, false)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := raceDial(ctx, []string{dead.Addr().String()}, dial); err == nil {
		t.Fatal("expected an error when every address is dead")
	}
}

// TestRaceDialSingleAddress passes through to the dial directly.
func TestRaceDialSingleAddress(t *testing.T) {
	good := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer good.Close()

	dial := func(ctx context.Context, a string) (net.Conn, error) {
		return plainTLSDial(ctx, a, "127.0.0.1", true, false)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := raceDial(ctx, []string{good.Listener.Addr().String()}, dial)
	if err != nil {
		t.Fatalf("single live address should dial fine: %v", err)
	}
	conn.Close()
}
