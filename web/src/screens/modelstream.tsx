import { useEffect, useRef, useState } from "react";
import { api, authedURL, type V2StreamChunk } from "../api";

// Live model output (Phase 5): the raw text the AI models write during an
// autonomous v2 run - the hidden reasoning first (dim), then the answer,
// exactly as it arrives from the provider. It observes; nothing here feeds
// back into the campaign.
//
// Two surfaces share one hook and one terminal renderer:
//   - ModelStreamPanel  - embedded under the task on the Autonomous screen
//   - ModelStreamScreen - the dedicated full-height screen (Tasks dropdown)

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
function Terminal({ blocks, live, height, fontSize }: {
  blocks: Block[];
  live: boolean;
  height: string | number;
  fontSize: number;
}) {
  const termRef = useRef<HTMLDivElement | null>(null);
  useFollow(termRef, blocks.length);
  const last = blocks[blocks.length - 1];
  const typing = live && last && (last.kind === "reasoning" || last.kind === "content");
  return (
    <div
      ref={termRef}
      style={{
        background: "#101014", border: "1px solid var(--line)", borderRadius: 4,
        padding: "12px 14px", height, overflowY: "auto",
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
            <div key={i} style={{ color: "#4d525a", margin: "10px 0 4px", fontSize: fontSize - 2, letterSpacing: 1.5 }}>
              ── NEW MODEL CALL ─────────────────────────────
            </div>
          );
        }
        const isReasoning = b.kind === "reasoning";
        return (
          <div key={i} style={{ marginBottom: 6, whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
            <span style={{
              fontSize: fontSize - 3, letterSpacing: 1.2, fontWeight: 700,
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
  );
}

// ModelStreamPanel is the compact embedded view (Autonomous screen).
export function ModelStreamPanel({ taskId }: { taskId: string }) {
  const { chunks, state } = useModelStream(taskId, 1500);
  const blocks = mergeChunks(chunks).slice(-MAX_RENDER);
  const live = state === "running" || state === "queued";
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
      <Terminal blocks={blocks} live={live} height="56vh" fontSize={12.5} />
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

// ModelStreamScreen is the dedicated full-height screen (Tasks dropdown):
// pick the task, watch the whole screen of raw model text.
export function ModelStreamScreen() {
  const [tasks, setTasks] = useState<V2Task[]>([]);
  const [taskId, setTaskId] = useState("");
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

  const task = tasks.find((t) => t.id === taskId);
  const blocks = mergeChunks(chunks).slice(-MAX_RENDER);
  const live = state === "running" || state === "queued";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10, minHeight: "100%" }}>
      <header style={{ display: "flex", alignItems: "baseline", gap: 14, flexWrap: "wrap" }}>
        <h2 style={{ margin: 0, fontSize: 26, letterSpacing: 2 }}>MODEL OUTPUT</h2>
        <span className="chip" style={live ? { color: "var(--low)", fontWeight: 700 } : undefined}>
          {live ? "LIVE" : state ? state.toUpperCase() : "IDLE"}
        </span>
        <span style={{ flex: 1 }} />
        <select
          value={taskId}
          onChange={(e) => setTaskId(e.target.value)}
          aria-label="task"
          className="mono"
          style={{ maxWidth: "55%", padding: "8px 10px" }}
        >
          {tasks.length === 0 && <option value="">(no tasks)</option>}
          {tasks.map((t) => (
            <option key={t.id} value={t.id}>
              {t.id.slice(0, 8)} · {t.status} · {t.target} · {t.goal.slice(0, 40)}
            </option>
          ))}
        </select>
      </header>
      {task && (
        <div className="muted small mono" style={{ display: "flex", gap: 14, flexWrap: "wrap" }}>
          <span>target {task.target}</span>
          <span>goal {task.goal}</span>
          <span>mode {task.mode}</span>
        </div>
      )}
      <Terminal blocks={blocks} live={live} height="calc(100vh - 230px)" fontSize={13.5} />
    </div>
  );
}
