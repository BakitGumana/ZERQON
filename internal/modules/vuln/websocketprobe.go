package vuln

// WebSocketProbe (v4 G1, register H-86 gap): the WS checks the HTTP client
// could never do. Three probes per discovered endpoint, all deterministic:
//
//   - unauthenticated connect: the upgrade handshake answers without any
//     credentials - the socket is open to everyone (low)
//   - origin validation (CSWSH): the handshake accepts a foreign Origin -
//     any website can open the socket with the victim's cookies attached
//     by the browser (high; the classic cross-site WebSocket hijack)
//   - message reflection: a marker text frame echoed back - input
//     validation absent on the socket (low)

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/httpclient"
)

type WebSocketProbe struct {
	DialTimeout time.Duration // per-handshake (default 5s)
	ReadTimeout time.Duration // per-read (default 2s)
}

func (WebSocketProbe) Name() string       { return "websocket" }
func (WebSocketProbe) MinMode() core.Mode { return core.ModeActive }

var wsPaths = []string{"/ws", "/websocket", "/socket", "/api/ws", "/socket.io/"}

// wsURL converts an http(s) target to a candidate ws(s) URL for the path.
func wsURL(base, path string) string {
	wsBase := strings.Replace(strings.Replace(base, "https://", "wss://", 1), "http://", "ws://", 1)
	return strings.TrimRight(wsBase, "/") + path
}

func (WebSocketProbe) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	dialTimeout := 5 * time.Second
	if t := mc.Settings.Timeout; t > 0 {
		dialTimeout = time.Duration(t * float64(time.Second))
	}
	readTimeout := 2 * time.Second

	reported := map[string]bool{}
	for _, p := range wsPaths {
		if !mc.CanRequest(ctx) {
			return nil
		}
		u := wsURL(base, p)
		if p == "/socket.io/" {
			u += "?EIO=4&transport=websocket"
		}

		// ---- probe 1: anonymous connect ----
		dctx, dcancel := context.WithTimeout(ctx, dialTimeout)
		conn, resp, err := websocket.Dial(dctx, u, &websocket.DialOptions{HTTPHeader: httpHeaderSafe()})
		dcancel()
		if err != nil {
			continue // not a WS endpoint (or auth required - fine)
		}
		_ = conn.Close(websocket.StatusNormalClosure, "")
		brain.Reason(mc, "probe", fmt.Sprintf("websocket: %s accepts an unauthenticated upgrade (HTTP %d)", u, resp.StatusCode))

		// ---- probe 2: CSWSH - foreign Origin accepted ----
		if !mc.CanRequest(ctx) {
			return nil
		}
		dctx2, dcancel2 := context.WithTimeout(ctx, dialTimeout)
		conn2, resp2, err := websocket.Dial(dctx2, u, &websocket.DialOptions{
			HTTPHeader: httpHeaderWith("Origin", "https://evil-rmw.example.com"),
		})
		dcancel2()
		if err == nil {
			_ = conn2.Close(websocket.StatusNormalClosure, "")
			if !reported["cswsh"] {
				reported["cswsh"] = true
				brain.Reason(mc, "conclusion", fmt.Sprintf("websocket: %s accepts a FOREIGN Origin during the handshake - cross-site WebSocket hijacking surface (the browser attaches the victim's cookies)", u))
				if err := mc.AddFinding(ctx, &core.Candidate{
					Title:       fmt.Sprintf("WebSocket accepts foreign Origin (CSWSH) - %s", p),
					Severity:    core.SevHigh,
					Asset:       p, URL: u, Kind: "ws-origin-validation",
					Description: fmt.Sprintf("The WebSocket handshake at %s accepts a request with Origin https://evil-rmw.example.com (HTTP %d). The browser sends cookies on WS handshakes, so ANY website can open this socket as the victim and read/write the channel - cross-site WebSocket hijacking. No unauthenticated finding is required: the origin check IS the control.", u, resp2.StatusCode),
					Remediation: "Validate the Origin header against an allowlist during the handshake and reject mismatched origins; do not rely on cookies alone.",
					Prior:       0.8, Deterministic: true,
					Baseline: &core.Probe{Status: 403, Body: ""},
					Payload:  &core.Probe{Status: resp2.StatusCode, Body: "handshake accepted with foreign Origin"},
					Reasoning: []string{
						"observation: handshake succeeded with Origin https://evil-rmw.example.com",
						"conclusion: origin validation absent - CSWSH surface",
					},
				}); err != nil {
					return err
				}
			}
		}

		// ---- probe 3: message reflection ----
		if !mc.CanRequest(ctx) {
			return nil
		}
		dctx3, dcancel3 := context.WithTimeout(ctx, dialTimeout)
		conn3, _, err := websocket.Dial(dctx3, u, &websocket.DialOptions{HTTPHeader: httpHeaderSafe()})
		dcancel3()
		if err != nil {
			continue
		}
		marker := "zqwsprobe-" + fmt.Sprint(time.Now().UnixNano())
		rctx, rcancel := context.WithTimeout(ctx, readTimeout)
		_ = conn3.Write(rctx, websocket.MessageText, []byte(marker))
		_, data, rerr := conn3.Read(rctx)
		rcancel()
		_ = conn3.Close(websocket.StatusNormalClosure, "")
		if rerr == nil && strings.Contains(string(data), marker) {
			if !reported["reflect"] {
				reported["reflect"] = true
				if err := mc.AddFinding(ctx, &core.Candidate{
					Title:       fmt.Sprintf("WebSocket echoes input without validation - %s", p),
					Severity:    core.SevLow,
					Asset:       p, URL: u, Kind: "ws-reflection",
					Description: fmt.Sprintf("A text frame containing %q was echoed back by the socket. Unvalidated echo means anything a peer injects into the channel (compromised client, cross-site socket) round-trips into other consumers - validate and type-check messages server-side.", marker),
					Remediation: "Validate and schema-check every inbound frame; never echo unprocessed input.",
					Prior:       0.7, Deterministic: true,
					Baseline: &core.Probe{Status: 200, Body: ""},
					Payload:  &core.Probe{Status: 200, Body: string(data)},
					Reasoning: []string{
						"observation: marker frame echoed verbatim",
						"conclusion: socket input validation absent",
					},
				}); err != nil {
					return err
				}
			}
		}
	}
	if len(reported) == 0 {
		mc.Logf("websocket: no exploitable WS surface across %d candidate path(s)", len(wsPaths))
	}
	return nil
}

func httpHeaderSafe() (h http.Header) {
	h = http.Header{}
	h.Set("User-Agent", httpclient.DefaultUA)
	return h
}

func httpHeaderWith(key, val string) (h http.Header) {
	h = httpHeaderSafe()
	h.Set(key, val)
	return h
}
