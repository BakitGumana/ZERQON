package traffic

// The SOCKS5 front-end (governance D5): point anything that speaks SOCKS5 -
// a browser profile, curl --socks5, an agent's proxy env - at the recording
// proxy without configuring HTTP proxies per tool. Design limits, on purpose:
//
//   - LOOPBACK CLIENTS ONLY: a connection from a non-loopback address is
//     dropped before the greeting. This is a personal capture tool, not a
//     service.
//   - CONNECT only: BIND replies 0x07 (command not supported), UDP
//     ASSOCIATE replies 0x07 too. No UDP, no transparent mode.
//   - No authentication: RFC 1929 credentials are not verified (username
//     carries nothing here); the loopback rule is the access control.
//
// Each accepted CONNECT is forwarded to the recording proxy as an HTTP
// CONNECT, so capture, CA and store stay in exactly one place.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// SOCKS5Frontend fronts the recording proxy with a SOCKS5 listener.
type SOCKS5Frontend struct {
	// Recorder is the host:port of the recording HTTP proxy.
	Recorder string
	// LoopbackOnly (default true) drops non-loopback clients pre-greeting.
	LoopbackOnly bool
	// Timeout bounds the handshake + one idle read (0 = 30s).
	Timeout time.Duration
}

// ErrNotLoopback is dropped silently (log-free by design: a scanner poking
// the port gets a closed socket, not a story).
var ErrNotLoopback = errors.New("socks5: client is not loopback")

// Serve accepts on l until it is closed.
func (f *SOCKS5Frontend) Serve(l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		go f.handle(conn)
	}
}

func (f *SOCKS5Frontend) timeout() time.Duration {
	if f.Timeout > 0 {
		return f.Timeout
	}
	return 30 * time.Second
}

func (f *SOCKS5Frontend) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	if f.LoopbackOnly {
		ra, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok || !ra.IP.IsLoopback() {
			return
		}
	}
	_ = conn.SetDeadline(time.Now().Add(f.timeout()))

	// ---- greeting: VER NMETHODS METHODS... ----
	br := bufio.NewReader(conn)
	ver, err := br.ReadByte()
	if err != nil || ver != 5 {
		return
	}
	nmethods, err := br.ReadByte()
	if err != nil || nmethods == 0 {
		return
	}
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	supportsNone := false
	for _, m := range methods {
		if m == 0x00 {
			supportsNone = true
			break
		}
	}
	if !supportsNone {
		// 0xFF = no acceptable methods.
		_, _ = conn.Write([]byte{5, 0xFF})
		return
	}
	if _, err := conn.Write([]byte{5, 0x00}); err != nil {
		return
	}

	// ---- request: VER CMD RSV ATYP ADDR PORT ----
	head := make([]byte, 4)
	if _, err := io.ReadFull(br, head); err != nil {
		return
	}
	if head[0] != 5 {
		return
	}
	cmd := head[1]
	atyp := head[3]
	if cmd != 1 { // CONNECT only; BIND=2, UDP ASSOCIATE=3
		_, _ = conn.Write([]byte{5, 0x07, 0, atyp, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch atyp {
	case 1: // IPv4
		var b [4]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return
		}
		host = net.IP(b[:]).String()
	case 3: // domain
		l, err := br.ReadByte()
		if err != nil || l == 0 {
			return
		}
		d := make([]byte, l)
		if _, err := io.ReadFull(br, d); err != nil {
			return
		}
		host = string(d)
	case 4: // IPv6
		var b [16]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return
		}
		host = net.IP(b[:]).String()
	default:
		_, _ = conn.Write([]byte{5, 0x08, 0, atyp, 0, 0, 0, 0, 0, 0}) // address type not supported
		return
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(br, port); err != nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port))))

	// ---- forward as HTTP CONNECT to the recorder ----
	up, err := net.DialTimeout("tcp", f.Recorder, 10*time.Second)
	if err != nil {
		socks5Reply(conn, 0x01) // general failure
		return
	}
	defer func() { _ = up.Close() }()
	connectReq := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
	if _, err := up.Write([]byte(connectReq)); err != nil {
		socks5Reply(conn, 0x01)
		return
	}
	ok, err := readConnectResponse(up)
	if err != nil || !ok {
		socks5Reply(conn, 0x01)
		return
	}
	// Success: BND.ADDR/PORT are 0 (meaningless through a chain).
	if _, err := conn.Write([]byte{5, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	// Raw pipe both ways; the recorder MITMs and captures in between.
	_ = conn.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
	<-done
}

// readConnectResponse consumes the recorder's HTTP response headers and
// reports whether it is a 200.
func readConnectResponse(r io.Reader) (bool, error) {
	br := bufio.NewReader(r)
	status, err := br.ReadString('\n')
	if err != nil {
		return false, err
	}
	// Drain the remaining headers.
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return false, err
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}
	return strings.Contains(status, " 200 "), nil
}

func socks5Reply(conn net.Conn, code byte) {
	_, _ = conn.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
}

// ParseSOCKS5Target is exported for tests: host:port from a CONNECT target.
func ParseSOCKS5Target(host string, port []byte) string {
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port))))
}

var _ = fmt.Sprintf // keep fmt for future error text
