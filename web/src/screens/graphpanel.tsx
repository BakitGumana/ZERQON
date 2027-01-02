import { useEffect, useState } from "react";
import { api, type SurfaceNode, type TrafficBody } from "../api";
import { showToast } from "../components/toast";

// The pieces around the map: search, replay, and what can be done from a node.

export type RepeaterSeed = { method: string; url: string; headers: Array<[string, string]>; body?: string; name?: string };

const said = (e: unknown) => String(e).replace(/^(Error: )?(\d+: )?/, "");

export function FindBox(props: { query: string; onQuery: (q: string) => void; at: number; found: number; onStep: (by: 1 | -1) => void }) {
  return (
    <div className="gm-find">
      <input type="search" value={props.query} placeholder="Find on the map" aria-label="Find on the map"
        onChange={(e) => props.onQuery(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter") props.onStep(e.shiftKey ? -1 : 1);
          else if (e.key === "Escape" && props.query) props.onQuery("");
          else return;
          e.preventDefault();
        }} />
      <span className="small muted" role="status">
        {props.query.trim() && (props.found === 0 ? "no match" : props.at < 0 ? `${props.found} found, Enter to visit` : `${props.at + 1} of ${props.found}`)}
      </span>
    </div>
  );
}

// Steps through the moments something happened, so quiet hours take no time.
export function ReplayBar(props: { times: number[]; time: number | null; onTime: (t: number | null) => void; onClose: () => void }) {
  const { times, time, onTime } = props;
  const [playing, setPlaying] = useState(false);
  const last = times.length - 1;
  const later = time === null ? -1 : times.findIndex((t) => t > time);
  const at = later < 0 ? last : Math.max(0, later - 1);
  useEffect(() => {
    if (!playing) return;
    const stride = Math.max(1, Math.round(times.length / 240));
    const timer = window.setTimeout(() => {
      const next = at + stride;
      if (next >= last) { onTime(null); setPlaying(false); } else onTime(times[next]);
    }, Math.min(700, Math.max(50, 14_000 / times.length)));
    return () => window.clearTimeout(timer);
  }, [playing, at, last, times, onTime]);
  if (times.length < 2) {
    return <div className="gm-time"><span className="small muted">Nothing to replay yet.</span><button type="button" className="b sm" onClick={props.onClose}>Close</button></div>;
  }
  const label = time === null ? "Now" : new Date(times[at]).toLocaleString();
  return (
    <div className="gm-time" role="group" aria-label="Replay">
      <button type="button" className="b sm main" onClick={() => {
        if (!playing && time === null) onTime(times[0]);
        setPlaying(!playing);
      }}>{playing ? "Pause" : "Play"}</button>
      <input type="range" min={0} max={last} value={at} aria-label="Moment" aria-valuetext={label}
        onChange={(e) => { setPlaying(false); const i = Number(e.target.value); onTime(i >= last ? null : times[i]); }} />
      <span className="small mono">{label}</span>
      <button type="button" className="b sm" onClick={props.onClose}>Close</button>
    </div>
  );
}

// The head of a captured request, as the Repeater wants it.
function seedFrom(x: TrafficBody, name: string): RepeaterSeed {
  const raw = x.request.replace(/\r\n/g, "\n");
  const cut = raw.indexOf("\n\n");
  const head = (cut < 0 ? raw : raw.slice(0, cut)).split("\n").slice(1);
  const headers = head.flatMap((line): Array<[string, string]> => {
    const c = line.indexOf(":");
    // the Repeater works the length out again after an edit
    return c > 0 && !/^(host|content-length)$/i.test(line.slice(0, c).trim()) ? [[line.slice(0, c).trim(), line.slice(c + 1).trim()]] : [];
  });
  return { method: x.method, url: x.url, headers, body: cut < 0 ? "" : raw.slice(cut + 2), name };
}

export function Evidence(props: { finding: SurfaceNode; proofs: SurfaceNode[]; onRepeater?: (seed: RepeaterSeed) => void }) {
  const { finding, proofs, onRepeater } = props;
  const [open, setOpen] = useState<TrafficBody | null>(null);
  const [busy, setBusy] = useState(false);
  const load = async (id: string | undefined, then: (x: TrafficBody) => void) => {
    if (!id) return;
    setBusy(true);
    try { then(await api.trafficBody(id)); } catch (e) { showToast(said(e), "err"); } finally { setBusy(false); }
  };
  // the exchange that shows the flaw, not the harmless one it was compared with
  const attack = proofs.find((p) => !p.label.startsWith("control ") && p.refs?.traffic_id);
  const url = finding.refs?.url;
  const send = () => {
    if (!onRepeater) return;
    if (!attack) { if (url) onRepeater({ method: "GET", url, headers: [], name: finding.label }); return; }
    void load(attack.refs?.traffic_id, (x) => {
      if (x.request_bytes > 64 * 1024) { showToast("This request is too large to copy whole. Open it from Traffic instead.", "err"); return; }
      onRepeater(seedFrom(x, finding.label));
    });
  };
  return (
    <section>
      <h4>Evidence</h4>
      {proofs.length === 0 && <p className="muted small">No proof is saved for this finding.</p>}
      {proofs.map((p) => (
        <div key={p.id} className="gm-proof">
          <div className="small">
            {p.label.startsWith("control ") ? "Comparison request" : "Proof"}{p.verify_status && <span className="muted"> · {p.verify_status}</span>}
            {p.refs?.traffic_id && (
              <button type="button" className="b sm" disabled={busy}
                onClick={() => (open?.id === p.refs?.traffic_id ? setOpen(null) : void load(p.refs?.traffic_id, setOpen))}>
                {open?.id === p.refs.traffic_id ? "Hide" : "Show exchange"}
              </button>
            )}
          </div>
          {p.quote && <pre>{p.quote}</pre>}
          {open && open.id === p.refs?.traffic_id && <>
            <pre aria-label="Request">{open.request}</pre>
            <pre aria-label="Response">{open.response}</pre>
            {open.truncated && <p className="muted small">Cut short; the whole exchange is under Traffic.</p>}
          </>}
        </div>
      ))}
      {onRepeater && (attack || /^https?:/i.test(url ?? "")) && (
        <button type="button" className="b sm" disabled={busy} title="Opens it in the Repeater; nothing is sent until you press Send" onClick={send}>
          {attack ? "Open request in Repeater" : "Open URL in Repeater"}
        </button>
      )}
    </section>
  );
}

// about names the node by kind and id only. Its text may have come from the
// target, and the planner obeys operator hints, so it must not travel in one.
export function HintBox(props: { taskId: string; about: string; running: boolean }) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const send = async () => {
    if (!text.trim()) return;
    setBusy(true);
    try {
      await api.taskHint(props.taskId, `About ${props.about}: ${text.trim()}`);
      setText("");
      showToast("Hint sent. The planner reads it at its next decision.", "ok");
    } catch (e) {
      showToast(said(e), "err");
    } finally {
      setBusy(false);
    }
  };
  return (
    <section>
      <h4>Hint for the planner</h4>
      {props.running ? <>
        <textarea rows={2} value={text} aria-label="Hint for the planner" placeholder="What should it try or avoid here?" onChange={(e) => setText(e.target.value)} />
        <p className="muted small">Sent as “About {props.about}: …”</p>
        <button type="button" className="b sm" disabled={busy || !text.trim()} onClick={() => void send()}>Send hint</button>
      </> : <p className="muted small">Only a running campaign takes hints.</p>}
    </section>
  );
}
