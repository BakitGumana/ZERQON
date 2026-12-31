import { useCallback, useEffect, useRef, useState } from "react";
import { authedURL } from "../api";

// The Browser screen (governance C): live view of the console's shared
// browser plus take-over / hand-back. While the operator holds the lease,
// every agent browser action is refused server-side; on hand-back the
// agent continues in the SAME tab. The shared page is resized to the stage,
// so the frame fills it; clicks map back onto viewport pixels.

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
  const imgRef = useRef<HTMLImageElement>(null);
  const stageRef = useRef<HTMLDivElement>(null);
  const esRef = useRef<EventSource | null>(null);
  const [fsOn, setFsOn] = useState(false);
  const [logOpen, setLogOpen] = useState(false);

  // Fit the shared page to the stage. Narrow stages keep a desktop width and
  // the same shape, so the frame still fills without cropping.
  const fitPage = useCallback(() => {
    const { clientWidth: w = 0, clientHeight: h = 0 } = stageRef.current ?? {};
    if (!w || !h) return;
    const width = Math.max(1024, w);
    const height = Math.round((width * h) / w);
    const img = imgRef.current;
    if (img?.naturalWidth === width && img.naturalHeight === height) return;
    browserPost("viewport", { width, height }).catch((err) => setError(String(err).replace(/^\d+: /, "")));
  }, []);
  useEffect(() => {
    const el = stageRef.current;
    if (!el) return;
    let timer = 0;
    const ro = new ResizeObserver(() => {
      window.clearTimeout(timer);
      timer = window.setTimeout(fitPage, 200);
    });
    ro.observe(el);
    return () => { ro.disconnect(); window.clearTimeout(timer); };
  }, [fitPage]);

  // The SSE stream is the live view: frame + state ~every 1.5s.
  useEffect(() => {
    const es = new EventSource(authedURL("/api/browser/view"));
    esRef.current = es;
    es.onmessage = (ev) => {
      try {
        const payload = JSON.parse(ev.data) as { png?: string; state: LeaseState; url?: string; error?: string };
        setState(payload.state);
        if (payload.png) setPng(payload.png);
        setError(payload.error ? `frame: ${payload.error}` : "");
      } catch {
        /* malformed frame: skip */
      }
    };
    es.onerror = () => setError("live view interrupted - check that Chrome/Edge is installed");
    return () => es.close();
  }, []);

  const op = useCallback(async (path: string, body?: unknown) => {
    setBusy(path);
    setError("");
    try {
      const st = (await browserPost(path, body)) as LeaseState;
      setState(st);
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    } finally {
      setBusy("");
    }
  }, []);

  const onFrameKey = (e: React.KeyboardEvent) => {
    if (state?.holder !== "operator") return;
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

  // Pointer relay: press on the frame sends a raw mouse-down, moves while the
  // button is held stream as throttled moves, release sends the up. A plain
  // click is just down+up at the same point. Native listeners so the drag
  // still tracks when the pointer leaves the frame.
  useEffect(() => {
    const img = imgRef.current;
    if (!img || !held || !hasFrame) return;
    const move = { x: 0, y: 0, timer: 0, last: 0 };
    const toViewport = (e: MouseEvent) => {
      const r = img.getBoundingClientRect();
      // Map back onto shared-viewport pixels. Until a resize reaches the next
      // frame the picture is centred inside its box, so subtract the bars.
      const scale = Math.min(r.width / img.naturalWidth, r.height / img.naturalHeight);
      return {
        x: (e.clientX - r.left - (r.width - img.naturalWidth * scale) / 2) / scale,
        y: (e.clientY - r.top - (r.height - img.naturalHeight * scale) / 2) / scale,
      };
    };
    const send = (action: string, x: number, y: number) => {
      browserPost("mouse", { action, x, y })
        .then((st) => setState(st))
        .catch((err) => setError(String(err).replace(/^\d+: /, "")));
    };
    const onDown = (e: MouseEvent) => {
      if (e.button !== 0) return;
      e.preventDefault();
      const p = toViewport(e);
      send("down", p.x, p.y);
    };
    const onMove = (e: MouseEvent) => {
      if (!(e.buttons & 1)) return;
      e.preventDefault();
      const p = toViewport(e);
      move.x = p.x;
      move.y = p.y;
      if (move.timer) return;
      move.timer = window.setTimeout(() => {
        move.timer = 0;
        move.last = performance.now();
        send("move", move.x, move.y);
      }, Math.max(0, 40 - (performance.now() - move.last)));
    };
    const onUp = (e: MouseEvent) => {
      if (e.button !== 0) return;
      const p = toViewport(e);
      send("up", p.x, p.y);
    };
    img.addEventListener("mousedown", onDown, { passive: false });
    window.addEventListener("mousemove", onMove, { passive: false });
    window.addEventListener("mouseup", onUp);
    return () => {
      img.removeEventListener("mousedown", onDown);
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
      if (move.timer) {
        window.clearTimeout(move.timer);
        move.timer = 0;
      }
    };
  }, [held, hasFrame]);

  // Fullscreen lives on the stage so only the live view fills the monitor.
  useEffect(() => {
    const h = () => setFsOn(!!document.fullscreenElement);
    document.addEventListener("fullscreenchange", h);
    return () => document.removeEventListener("fullscreenchange", h);
  }, []);

  const toggleFullscreen = () => {
    const el = stageRef.current;
    if (!el) return;
    if (document.fullscreenElement) void document.exitFullscreen();
    else void el.requestFullscreen().catch((err) => setError(`fullscreen: ${String(err)}`));
  };

  const takeOver = () => {
    setNavURL(state?.url ?? "");
    void op("takeover", { by: "operator", reason: "operator take-over from console" });
  };
  const go = () => {
    if (held && navURL.trim()) void op("navigate", { url: navURL.trim() });
  };
  const actions = state?.actions ?? [];

  return (
    <div className="browser-page">
      <header className="browser-bar">
        <h2>Browser</h2>
        <span
          className={`chip ${held ? "warn" : "info"}`}
          title={held && state?.expires ? `Agents wait until you hand back, or until ${new Date(state.expires).toLocaleTimeString()}` : undefined}
        >
          {held ? "You are in control" : state ? "Agent in control" : "Connecting"}
        </span>
        <input
          className="mono"
          aria-label="Address"
          value={held ? navURL : state?.url ?? ""}
          onChange={(e) => setNavURL(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter") go(); }}
          placeholder={held ? "https://your-target.example/login" : "Take over to open a page"}
          disabled={!held}
        />
        <button className="btn-secondary" disabled={!held || busy !== "" || !navURL.trim()} onClick={go}>Go</button>
        <button className="btn-secondary" aria-expanded={logOpen} disabled={actions.length === 0} onClick={() => setLogOpen((o) => !o)}>Log</button>
        <button className="btn-secondary" onClick={toggleFullscreen}>Full screen</button>
        {held ? (
          <button className="btn-primary" disabled={busy !== ""} onClick={() => void op("handback", { by: "operator" })}>Hand back</button>
        ) : (
          <button className="btn-primary" title="For captchas, email codes and 2FA. Agents wait while you are in control." disabled={busy !== ""} onClick={takeOver}>Take over</button>
        )}
      </header>

      <div ref={stageRef} className={`browser-stage${held ? " held" : ""}`}>
        {/* Errors and the log float ON the frame: in-flow panels would shrink it. */}
        {error && <div className="browser-overlay top"><p className="chip err">{error}</p></div>}
        {png ? (
          <img
            ref={imgRef}
            className="browser-frame"
            src={`data:image/png;base64,${png}`}
            alt="shared browser viewport"
            tabIndex={held ? 0 : -1}
            draggable={false}
            // A server restart or another window can change the page size: put it
            // back. Only the focused window does, so two never fight over it.
            onLoad={() => { if (document.hasFocus()) fitPage(); }}
            onKeyDown={onFrameKey}
          />
        ) : (
          <p className="empty-note">{state ? "Waiting for the first picture…" : "Connecting to the shared browser…"}</p>
        )}
        {(logOpen && !fsOn) && actions.length > 0 && (
          <div className="browser-overlay bottom">
            <div className="browser-log mono small">
              {actions.slice().reverse().map((a, i) => <div key={i}>{a}</div>)}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
