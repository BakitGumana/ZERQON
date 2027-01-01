import { useEffect, useRef, useState } from "react";
import { useKept } from "../hooks/useKept";
import { api, authedURL, type V2StreamChunk } from "../api";

// Live model output (Phase 5): the raw text the AI models write during an
// autonomous v2 run - the hidden reasoning first (dim), then the answer,
// exactly as it arrives from the provider. It observes; nothing here feeds
// back into the campaign.
//
// The dedicated full-height screen lives under Tasks -> Model output; the
// Autonomous screen links to it rather than embedding a second copy.

const MAX_RENDER = 120;

type Block = { at: string; kind: string; text: string };

// mergeChunks folds consecutive same-kind fragments into blocks so the
// terminal reads like the model's own paragraphs (reasoning block, then
// the answer) instead of one line per SSE delta. call_start markers pass
// through as separators.
export function mergeChunks(chunks: V2StreamChunk[]): Block[] {
  const blocks: Block[] = [];
  for (const c of chunks) {
    const last = blocks[blocks.length - 1];
    if (c.kind === "call_start") {
      blocks.push({ at: c.at, kind: "call_start", text: "" });
      continue;
    }
    if (last && last.kind === c.kind) {
      last.text += c.text ?? "";
    } else {
      blocks.push({ at: c.at, kind: c.kind, text: c.text ?? "" });
    }
  }
  return blocks;
}

// useModelStream polls the task's model-output ring buffer.
function useModelStream(taskId: string, intervalMs: number) {
  const [chunks, setChunks] = useState<V2StreamChunk[]>([]);
  const [state, setState] = useState("");
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    setChunks([]);
    setState("");
    const tick = async () => {
      if (!taskId) return;
      try {
        const r = await api.taskModelStream(taskId);
        if (!alive.current) return;
        setChunks(r.chunks ?? []);
        setState(r.state ?? "");
      } catch { /* transient - the next tick retries */ }
    };
    void tick();
    const t = window.setInterval(() => { void tick(); }, intervalMs);
    return () => { alive.current = false; window.clearInterval(t); };
  }, [taskId, intervalMs]);

  return { chunks, state };
}

// useFollow keeps the terminal scrolled to the newest line unless the
// operator scrolls up to read.
function useFollow(termRef: React.RefObject<HTMLDivElement | null>, deps: unknown) {
  useEffect(() => {
    const el = termRef.current;
    if (!el) return;
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 120;
    if (nearBottom) el.scrollTop = el.scrollHeight;
  }, [deps, termRef]);
}

// Terminal renders the merged model output as a scrolling dark terminal.
// fill=true lets the parent flex own the height (the full-bleed screen);
// otherwise height is a fixed CSS length.
function Terminal({ blocks, live, height, fontSize, fill }: {
  blocks: Block[];
  live: boolean;
  height?: string | number;
  fontSize: number;
  fill?: boolean;
}) {
  const termRef = useRef<HTMLDivElement | null>(null);
  useFollow(termRef, blocks.length);
  const last = blocks[blocks.length - 1];
  const typing = live && last && (last.kind === "reasoning" || last.kind === "content");
  return (
    <div
      ref={termRef}
      style={{
        background: "var(--stream-bg)", border: "1px solid var(--line)", borderRadius: 4,
        padding: "12px 14px",
        ...(fill ? { flex: "1 1 0", minHeight: 0, height: "auto" } : { height }),
        overflowY: "auto",
        fontFamily: "ui-monospace, 'Cascadia Mono', Consolas, monospace",
        fontSize, lineHeight: 1.6,
      }}
      aria-label="live model output"
    >
      {blocks.length === 0 && (
        <div style={{ color: "var(--info)" }}>
          {live
            ? "Waiting for the first model call - the raw reasoning and answer text stream here as the model writes it."
            : "No model output recorded yet. Start a campaign and everything the models write streams here."}
        </div>
      )}
      {blocks.map((b, i) => {
        if (b.kind === "call_start") {
          return (
            <div key={i} style={{ color: "var(--stream-dim)", margin: "10px 0 4px", fontSize: fontSize - 0.5, letterSpacing: 1.5 }}>
              ── NEW MODEL CALL ─────────────────────────────
            </div>
          );
        }
        const isReasoning = b.kind === "reasoning";
        return (
          <div key={i} style={{ marginBottom: 6, whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
            <span style={{
              fontSize: fontSize - 1.5, letterSpacing: 1.2, fontWeight: 700,
              color: isReasoning ? "var(--med)" : "var(--low)",
              display: "block", marginBottom: 2,
            }}>
              {isReasoning ? "THINKING" : "ANSWER"}
            </span>
            <span style={{
              color: isReasoning ? "var(--stream-thinking)" : "var(--stream-text)",
              fontStyle: isReasoning ? "italic" : "normal",
            }}>
              {b.text}
            </span>
          </div>
        );
      })}
      {typing && <div style={{ color: "var(--stream-dim)" }}>▌</div>}
    </div>
  );
}

// V2Task mirrors the autonomous screen's task row (id + display fields).
type V2Task = {
  id: string;
  target: string;
  goal: string;
  mode: string;
  status: string;
  created_at: string;
};

// ModelStreamScreen is the dedicated full-bleed screen (Tasks dropdown):
// the whole viewport is the terminal - one slim header row, no gaps.
export function ModelStreamScreen() {
  const [tasks, setTasks] = useState<V2Task[]>([]);
  const [taskId, setTaskId] = useKept("modelstream.taskId", "");
  const { chunks, state } = useModelStream(taskId, 1500);

  useEffect(() => {
    const load = async () => {
      try {
        const res = await fetch(authedURL("/api/v2/tasks?limit=50"), { headers: { Accept: "application/json" } });
        if (!res.ok) return;
        const list = await res.json() as { tasks?: V2Task[] };
        const ts = list.tasks ?? [];
        setTasks(ts);
        setTaskId((cur) => (cur && ts.some((t) => t.id === cur) ? cur : ts[0]?.id || ""));
      } catch { /* transient - the next tick retries */ }
    };
    void load();
    const t = window.setInterval(() => { void load(); }, 5000);
    return () => window.clearInterval(t);
  }, []);

  const blocks = mergeChunks(chunks).slice(-MAX_RENDER);
  const live = state === "running" || state === "queued";

  return (
    <div className="model-page">
      <header style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
        <h2 style={{ margin: 0, fontSize: 20, letterSpacing: 2 }}>MODEL OUTPUT</h2>
        <span className="chip" style={live ? { color: "var(--low)", fontWeight: 700 } : undefined}>
          {live ? "LIVE" : state ? state.toUpperCase() : "IDLE"}
        </span>
        <span style={{ flex: 1 }} />
        <select
          value={taskId}
          onChange={(e) => setTaskId(e.target.value)}
          aria-label="task"
          className="mono"
          style={{ maxWidth: "60%", padding: "6px 10px" }}
        >
          {tasks.length === 0 && <option value="">(no tasks)</option>}
          {tasks.map((t) => (
            <option key={t.id} value={t.id}>
              {t.id.slice(0, 8)} · {t.status} · {t.target} · {t.goal.slice(0, 40)}
            </option>
          ))}
        </select>
      </header>
      <Terminal blocks={blocks} live={live} fill fontSize={12} />
    </div>
  );
}
