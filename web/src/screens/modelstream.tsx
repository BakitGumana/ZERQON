import { useEffect, useRef, useState } from "react";
import { api, type V2StreamChunk } from "../api";

// Live model output (Phase 5): a whole-screen terminal of the raw text the
// AI models write during an autonomous v2 run - the hidden reasoning first
// (dim), then the answer, exactly as it arrives from the provider. It
// observes; nothing here feeds back into the campaign.

const MAX_RENDER = 120;

// mergeChunks folds consecutive same-kind fragments into blocks so the
// terminal reads like the model's own paragraphs (reasoning block, then
// the answer) instead of one line per SSE delta.
type Block = { at: string; kind: string; text: string; live?: boolean };

function mergeChunks(chunks: V2StreamChunk[]): Block[] {
  const blocks: Block[] = [];
  for (const c of chunks) {
    const last = blocks[blocks.length - 1];
    if (c.kind === "call_start") {
      blocks.push({ at: c.at, kind: "call_start", text: "" });
      continue;
    }
    if (last && last.kind === c.kind && !last.live) {
      last.text += c.text ?? "";
    } else {
      blocks.push({ at: c.at, kind: c.kind, text: c.text ?? "" });
    }
  }
  return blocks;
}

export function ModelStreamPanel({ taskId }: { taskId: string }) {
  const [chunks, setChunks] = useState<V2StreamChunk[]>([]);
  const [state, setState] = useState("");
  const [live, setLive] = useState(false);
  const termRef = useRef<HTMLDivElement | null>(null);
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    setChunks([]);
    const tick = async () => {
      try {
        const r = await api.taskModelStream(taskId);
        if (!alive.current) return;
        setChunks(r.chunks ?? []);
        setState(r.state ?? "");
        setLive(r.state === "running" || r.state === "queued");
      } catch { /* transient - the next tick retries */ }
    };
    void tick();
    const t = window.setInterval(() => { void tick(); }, 1500);
    return () => { alive.current = false; window.clearInterval(t); };
  }, [taskId]);

  useEffect(() => {
    const el = termRef.current;
    if (!el) return;
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 120;
    if (nearBottom) el.scrollTop = el.scrollHeight;
  }, [chunks]);

  const blocks = mergeChunks(chunks).slice(-MAX_RENDER);
  const lastBlock = blocks[blocks.length - 1];
  const typing = live && lastBlock && (lastBlock.kind === "reasoning" || lastBlock.kind === "content");

  return (
    <div className="panel" style={{ marginTop: 16 }}>
      <div className="panel-head-bar">
        <div className="panel-head">
          <h3>Model output - live</h3>
          <span className="mono muted small">
            {live ? "streaming" : state ? `run ${state}` : ""}
          </span>
        </div>
        <span className="chip" style={live ? { color: "var(--low)" } : undefined}>
          {live ? "live" : "idle"}
        </span>
      </div>
      <div
        ref={termRef}
        style={{
          background: "#101014", border: "1px solid var(--line)", borderRadius: 4,
          padding: "12px 14px", height: "56vh", overflowY: "auto",
          fontFamily: "ui-monospace, 'Cascadia Mono', Consolas, monospace",
          fontSize: 12.5, lineHeight: 1.6,
        }}
        aria-label="live model output"
      >
        {blocks.length === 0 && (
          <div style={{ color: "var(--info)" }}>
            {live
              ? "Waiting for the first model call - the raw reasoning and answer text stream here as the model writes it."
              : "No model output recorded for this run yet. Start the campaign and everything the models write streams here."}
          </div>
        )}
        {blocks.map((b, i) => {
          if (b.kind === "call_start") {
            return (
              <div key={i} style={{ color: "#4d525a", margin: "10px 0 4px", fontSize: 10, letterSpacing: 1.5 }}>
                ── NEW MODEL CALL ─────────────────────────────
              </div>
            );
          }
          const isReasoning = b.kind === "reasoning";
          return (
            <div key={i} style={{ marginBottom: 6, whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
              <span style={{
                fontSize: 9, letterSpacing: 1.2, fontWeight: 700,
                color: isReasoning ? "var(--med)" : "var(--low)",
                display: "block", marginBottom: 2,
              }}>
                {isReasoning ? "THINKING" : "ANSWER"}
              </span>
              <span style={{
                color: isReasoning ? "#8a8f98" : "#d6d9de",
                fontStyle: isReasoning ? "italic" : "normal",
              }}>
                {b.text}
              </span>
            </div>
          );
        })}
        {typing && <div style={{ color: "#5b6068" }}>▌</div>}
      </div>
    </div>
  );
}
