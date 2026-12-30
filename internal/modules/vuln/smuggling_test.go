package vuln

// v4 G3: request smuggling tests. The desynced server is a real TCP
// listener answering A, holding B; the honest server answers both.

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

// desyncFramingListener simulates the vulnerable chain: a request carrying
// Transfer-Encoding is answered after its CL-body, then the connection
// HANGS (the back-end is waiting for TE framing that never completes) -
// the timing signature. A plain-CL request (the control) is answered
// normally for both A and B.
func desyncFramingListener(t *testing.T) net.Listener {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, aerr := l.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for round := 0; round < 2; round++ {
					line, rerr := r.ReadString('\n') // request line
					if rerr != nil || line == "" {
						return
					}
					isTE := false
					cl := 0
					for {
						h, herr := r.ReadString('\n')
						if herr != nil || h == "\r\n" {
							break
						}
						low := strings.ToLower(h)
						if strings.HasPrefix(low, "transfer-encoding") {
							isTE = true
						}
						if strings.HasPrefix(low, "content-length") {
							fmt.Sscanf(h, "content-length:%d", &cl)
						}
					}
					body := make([]byte, cl)
					if cl > 0 {
						if _, berr := readFull(r, body); berr != nil {
							return
						}
					}
					_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
					if isTE {
						// THE DESYNC: the back-end interpreted A via TE and is
						// still waiting for framing that never completes - hang
						_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
						for {
							if _, rerr := r.ReadByte(); rerr != nil {
								return
							}
						}
					}
				}
			}(conn)
		}
	}()
	return l
}

func readFull(r *bufio.Reader, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		b, err := r.ReadByte()
		if err != nil {
			return n, err
		}
		buf[n] = b
		n++
	}
	return n, nil
}

func TestSmugglingDesyncConfirmed(t *testing.T) {
	l := desyncFramingListener(t)
	defer l.Close()

	// point the scanner's target at the raw listener port (the listener IS
	// the front-end/back-end chain under test); short wire timeout so the
	// hang signature resolves fast
	addr := l.Addr().String()
	mc, rec := vulnHarness(t, "http://"+addr)
	mc.Settings.Timeout = 2
	if err := (RequestSmuggling{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	found := false
	var verdict core.Verdict
	for _, f := range rec.all() {
		if strings.HasPrefix(kindOf(f), "smuggling:") {
			found = true
			verdict = f.Verdict
		}
	}
	if !found {
		t.Fatalf("smuggling finding missing, got %d findings", len(rec.all()))
	}
	if verdict != core.VerdictSuspected && verdict != core.VerdictVulnerable {
		t.Fatalf("verdict = %v, want suspected/vulnerable", verdict)
	}
}

func TestSmugglingHonestServerClean(t *testing.T) {
	// honest chain: answers every request of any pair immediately - no TE
	// hang, no anomalous second response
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
				for round := 0; round < 2; round++ {
					if _, rerr := r.ReadString('\n'); rerr != nil {
						return
					}
					cl := 0
					for {
						h, herr := r.ReadString('\n')
						if herr != nil || h == "\r\n" {
							break
						}
						if strings.HasPrefix(strings.ToLower(h), "content-length") {
							fmt.Sscanf(h, "content-length:%d", &cl)
						}
					}
					if cl > 0 {
						body := make([]byte, cl)
						if _, berr := readFull(r, body); berr != nil {
							return
						}
					}
					_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
				}
			}(conn)
		}
	}()

	addr := l.Addr().String()
	mc, rec := vulnHarness(t, "http://"+addr)
	mc.Settings.Timeout = 2
	if err := (RequestSmuggling{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	for _, f := range rec.all() {
		if strings.HasPrefix(kindOf(f), "smuggling:") {
			t.Fatal("honest chain - no desync finding allowed")
		}
	}
}

// B2 regression: a static host answering 405 to every POST used to produce
// verdict=vulnerable, conf 0.8, Deterministic, severity CRITICAL - the
// smuggled-B signature keyed on "B answered >=400" with the control only
// checked for transport success. The directly-issued POST baseline makes
// 405 the NORMAL answer, so it can never fire.
func TestSmugglingStatic405ServerClean(t *testing.T) {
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
				for round := 0; round < 2; round++ {
					if _, rerr := r.ReadString('\n'); rerr != nil {
						return
					}
					cl := 0
					for {
						h, herr := r.ReadString('\n')
						if herr != nil || h == "\r\n" {
							break
						}
						if strings.HasPrefix(strings.ToLower(h), "content-length") {
							fmt.Sscanf(h, "content-length:%d", &cl)
						}
					}
					if cl > 0 {
						body := make([]byte, cl)
						if _, berr := readFull(r, body); berr != nil {
							return
						}
					}
					// THE STATIC HOST: every POST is a 405, GETs are fine.
					_, _ = c.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nContent-Length: 0\r\n\r\n"))
				}
			}(conn)
		}
	}()

	addr := l.Addr().String()
	mc, rec := vulnHarness(t, "http://"+addr)
	mc.Settings.Timeout = 2
	if err := (RequestSmuggling{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	for _, f := range rec.all() {
		if strings.HasPrefix(kindOf(f), "smuggling:") {
			t.Fatalf("405 static host must not produce a smuggling finding: %s (%v)", f.Title, f.Verdict)
		}
	}
}

// B1 regression: the loop used to `return nil` after the first AddFinding,
// so once CL.TE fired, TE.CL was never tested - one smuggling finding per
// scan, whichever case came first. Both desync classes must be reported.
func TestSmugglingBothDesyncClassesReported(t *testing.T) {
	l := desyncFramingListener(t)
	defer l.Close()

	addr := l.Addr().String()
	mc, rec := vulnHarness(t, "http://"+addr)
	mc.Settings.Timeout = 2
	if err := (RequestSmuggling{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, f := range rec.all() {
		if strings.HasPrefix(kindOf(f), "smuggling:") {
			kinds[kindOf(f)] = true
		}
	}
	if !kinds["smuggling:cl.te"] || !kinds["smuggling:te.cl"] {
		t.Fatalf("both desync classes must be tested and reported, got %v", kinds)
	}
}

// B3 regression: a uniformly SLOW target used to trip the timing signature
// (B nil + control transport-success) even when the control was just as
// slow - a server that takes ~1s for everything read as a desync. The
// signature now requires the pair to be several times slower than the
// control; a uniformly slow hold stays silent.
func TestSmugglingUniformSlowNotSuspected(t *testing.T) {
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
				for round := 0; round < 2; round++ {
					line, rerr := r.ReadString('\n')
					if rerr != nil || line == "" {
						return
					}
					isTE := false
					cl := 0
					for {
						h, herr := r.ReadString('\n')
						if herr != nil || h == "\r\n" {
							break
						}
						low := strings.ToLower(h)
						if strings.HasPrefix(low, "transfer-encoding") {
							isTE = true
						}
						if strings.HasPrefix(low, "content-length") {
							fmt.Sscanf(h, "content-length:%d", &cl)
						}
					}
					if cl > 0 {
						body := make([]byte, cl)
						if _, berr := readFull(r, body); berr != nil {
							return
						}
					}
					// UNIFORMLY SLOW: every response (baselines, control,
					// pair A) takes ~900ms. TE-carrying requests answer A
					// slowly, then hold B - but the control was just as
					// slow, so the pair/control ratio stays ~1.
					time.Sleep(900 * time.Millisecond)
					_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
					if isTE {
						_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
						for {
							if _, rerr := r.ReadByte(); rerr != nil {
								return
							}
						}
					}
				}
			}(conn)
		}
	}()

	addr := l.Addr().String()
	mc, rec := vulnHarness(t, "http://"+addr)
	mc.Settings.Timeout = 3
	if err := (RequestSmuggling{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	for _, f := range rec.all() {
		if strings.HasPrefix(kindOf(f), "smuggling:") {
			t.Fatalf("uniformly slow target must not read as a desync: %s (%v)", f.Title, f.Verdict)
		}
	}
}
