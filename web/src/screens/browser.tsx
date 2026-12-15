import { useCallback, useEffect, useRef, useState } from "react";
import { authedURL } from "../api";

// The Browser screen (governance C): live view of the console's shared
// browser plus take-over / hand-back. While the operator holds the lease,
// every agent browser action is refused server-side; on hand-back the
// agent continues in the SAME tab. Click/type relay coordinates straight
// from the rendered frame (displayed 1:1) onto viewport pixels.

type LeaseState = {
  holder: "agent" | "operator";
  holder_name?: string;
  reason?: string;
  since?: string;
  expires?: string;
  url?: string;
  actions?: string[];
};

async function browserPost(path: string, body?: unknown) {
  const res = await fetch(authedURL(`/api/browser/${path}`), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${await res.text()}`);
  return res.json() as Promise<LeaseState>;
}

export function BrowserScreen() {
  const [state, setState] = useState<LeaseState | null>(null);
  const [png, setPng] = useState("");
  const [error, setError] = useState("");
  const [navURL, setNavURL] = useState("");
  const [busy, setBusy] = useState("");
  const [opHeld, setOpHeld] = useState(false);
  const imgRef = useRef<HTMLImageElement>(null);
  const esRef = useRef<EventSource | null>(null);

  // The SSE stream is the live view: frame + state ~every 1.5s.
  useEffect(() => {
    const es = new EventSource(authedURL("/api/browser/view"));
    esRef.current = es;
    es.onmessage = (ev) => {
      try {
        const payload = JSON.parse(ev.data) as { png?: string; state: LeaseState; url?: string; error?: string };
        setState(payload.state);
        if (payload.png) setPng(payload.png);
        if (payload.url) setNavURL((cur) => (cur ? cur : payload.url!));
        setError(payload.error ? `frame: ${payload.error}` : "");
      } catch {
        /* malformed frame: skip */
      }
    };
    es.onerror = () => setError("live view interrupted — check that Chrome/Edge is installed");
    return () => es.close();
  }, []);

  const op = useCallback(async (path: string, body?: unknown) => {
    setBusy(path);
    setError("");
    try {
      const st = (await browserPost(path, body)) as LeaseState;
      setState(st);
      if (path === "takeover") setOpHeld(true);
      if (path === "handback") setOpHeld(false);
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    } finally {
      setBusy("");
    }
  }, []);

  const onFrameClick = (e: React.MouseEvent<HTMLImageElement>) => {
    if (!opHeld || !imgRef.current) return;
    const rect = imgRef.current.getBoundingClientRect();
    // The frame renders 1:1; scale only if CSS shrank it.
    const sx = imgRef.current.naturalWidth / rect.width;
    const sy = imgRef.current.naturalHeight / rect.height;
    void op("click", { x: (e.clientX - rect.left) * sx, y: (e.clientY - rect.top) * sy });
  };

  const onFrameKey = (e: React.KeyboardEvent) => {
    if (!opHeld) return;
    if (e.key.length === 1) void op("type", { text: e.key });
    else void op("key", { key: e.key });
  };

  const held = state?.holder === "operator";
  const hasFrame = png !== "";

  // Wheel events on the frame scroll the shared page. React's synthetic wheel
  // listener is passive, so attach natively to cancel the console's own
  // scroll and coalesce deltas into ~60ms bursts.
  useEffect(() => {
    const img = imgRef.current;
    if (!img || !held || !hasFrame) return;
    const w = { dx: 0, dy: 0, timer: 0 };
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const unit = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? 400 : 1;
      w.dx += e.deltaX * unit;
      w.dy += e.deltaY * unit;
      if (w.timer) return;
      w.timer = window.setTimeout(() => {
        const { dx, dy } = w;
        w.dx = 0;
        w.dy = 0;
        w.timer = 0;
        if (!dx && !dy) return;
        browserPost("scroll", { dx, dy })
          .then((st) => setState(st))
          .catch((err) => setError(String(err).replace(/^\d+: /, "")));
      }, 60);
    };
    img.addEventListener("wheel", onWheel, { passive: false });
    return () => {
      img.removeEventListener("wheel", onWheel);
      if (w.timer) {
        window.clearTimeout(w.timer);
        w.timer = 0;
      }
    };
  }, [held, hasFrame]);

  return (
    <div className="browser-page">
      <header className="page-head">
        <div>
          <h2>Browser</h2>
          <p className="muted small">
            The shared browser the agents render through. Take over for captchas, email codes and 2FA —
            agent browser actions are refused while you hold it, and on hand-back they continue in this same tab.
          </p>
        </div>
        <div>
          {held ? (
            <button className="primary" disabled={busy !== ""} onClick={() => void op("handback", { by: "operator" })}>
              ⤺ Hand back to agent
            </button>
          ) : (
            <button className="primary" disabled={busy !== ""} onClick={() => void op("takeover", { by: "operator", reason: "operator take-over from console" })}>
              ✋ Take over
            </button>
          )}
        </div>
      </header>

      {state?.holder === "operator" && (
        <div className="panel panel-pad" style={{ marginBottom: 8 }}>
          <b>Operator hold</b>
          {state.reason ? <> — {state.reason}</> : null}
          <span className="muted small">
            {" "}· since {state.since ? new Date(state.since).toLocaleTimeString() : "?"} · expires{" "}
            {state.expires ? new Date(state.expires).toLocaleTimeString() : "?"} · agent browser actions are refused until you hand back
          </span>
        </div>
      )}
      {state?.holder === "agent" && state.url && (
        <div className="panel panel-pad" style={{ marginBottom: 8 }}>
          <span className="muted small">Agent is on <span className="mono">{state.url}</span> — take over to act on this exact tab.</span>
        </div>
      )}

      {error && <p className="chip err" style={{ display: "inline-block", marginBottom: 8 }}>{error}</p>}

      <div className="panel panel-pad" style={{ marginBottom: 8 }}>
        <div style={{ display: "flex", gap: 8, alignItems: "end", flexWrap: "wrap" }}>
          <label className="set-card-label" style={{ flex: 1, minWidth: 320 }}>
            <span>Navigate {held ? "" : "(take over first)"}</span>
            <input
              className="mono"
              value={navURL}
              onChange={(e) => setNavURL(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && held && navURL.trim()) void op("navigate", { url: navURL.trim() });
              }}
              placeholder="https://target.example/login"
              disabled={!held}
            />
          </label>
          <button
            className="btn-primary"
            disabled={!held || busy !== "" || !navURL.trim()}
            onClick={() => void op("navigate", { url: navURL.trim() })}
          >
            Go
          </button>
        </div>
        {held && (
          <p className="muted small" style={{ marginTop: 6 }}>
            Click the frame to click the page; scroll over it to scroll the page; type while focused to send keys. Enter submits.
          </p>
        )}
      </div>

      <div className={`panel browser-stage${png ? "" : " panel-pad"}`} style={{ position: "relative" }}>
        {png ? (
          <img
            ref={imgRef}
            className="browser-frame"
            src={`data:image/png;base64,${png}`}
            alt="shared browser viewport"
            tabIndex={held ? 0 : -1}
            onClick={onFrameClick}
            onKeyDown={onFrameKey}
            style={{
              outline: held ? "2px solid var(--warn, #c77700)" : "none",
              cursor: held ? "crosshair" : "default",
            }}
          />
        ) : (
          <p className="empty-note" style={{ padding: 40, textAlign: "center" }}>
            {state ? "browser attached - waiting for the first frame…" : "connecting to the shared browser…"}
          </p>
        )}
      </div>

      {state?.actions && state.actions.length > 0 && (
        <div className="panel panel-pad" style={{ marginTop: 8 }}>
          <h3>Action log</h3>
          <div className="mono small muted" style={{ maxHeight: 110, overflowY: "auto" }}>
            {state.actions.slice().reverse().map((a, i) => <div key={i}>{a}</div>)}
          </div>
        </div>
      )}
    </div>
  );
}
