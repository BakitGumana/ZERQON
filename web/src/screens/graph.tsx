import { useCallback, useEffect, useRef, useState } from "react";
import { api, type CorpusReport, type CoverageRow, type GraphAsset, type GraphGoal, type GraphNode, type GraphTrace, type V2TaskLite } from "../api";

// Graph views (gap-closure G3): the v2 engine's exploration graph and the
// per-task coverage ledger on one dependency-free canvas. A naive O(n²)
// force simulation is fine here - asset and node counts are small, and the
// plan caps rendering rather than pulling a chart library.

type ViewMode = "exploration" | "coverage";

type SimNode = {
  id: string;
  label: string;
  kind: string; // node kind (exploration) or coverage state (coverage view)
  x: number;
  y: number;
  vx: number;
  vy: number;
  pinned?: boolean;
};

const KIND_COLORS: Record<string, string> = {
  goal: "var(--acc)",
  intent: "var(--warn)",
  fact: "var(--ok)",
  finding: "var(--crit)",
  hint: "var(--muted)",
  tested: "var(--ok)",
  untested: "var(--warn)",
  out_of_scope: "var(--muted)",
};

const NODE_RADIUS: Record<string, number> = {
  goal: 9,
  intent: 7,
  fact: 6,
  finding: 8,
  hint: 5,
  tested: 7,
  untested: 6,
  out_of_scope: 5,
};

function colorFor(kind: string): string {
  return KIND_COLORS[kind] ?? "var(--muted)";
}

// tick runs one O(n²) simulation step: pair repulsion, edge springs, center
// pull, velocity damping. Small graphs settle in a few hundred ticks.
function tick(nodes: SimNode[], edges: Array<[number, number]>, alpha: number) {
  const n = nodes.length;
  if (n === 0) return;
  for (let i = 0; i < n; i++) {
    const a = nodes[i];
    for (let j = i + 1; j < n; j++) {
      const b = nodes[j];
      let dx = b.x - a.x;
      let dy = b.y - a.y;
      let d2 = dx * dx + dy * dy;
      if (d2 < 1) {
        dx = (Math.random() - 0.5) * 2;
        dy = (Math.random() - 0.5) * 2;
        d2 = 4;
      }
      const f = (1600 * alpha) / d2;
      const d = Math.sqrt(d2);
      const fx = (dx / d) * f;
      const fy = (dy / d) * f;
      a.vx -= fx;
      a.vy -= fy;
      b.vx += fx;
      b.vy += fy;
    }
  }
  for (const [i, j] of edges) {
    const a = nodes[i];
    const b = nodes[j];
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    const d = Math.max(1, Math.sqrt(dx * dx + dy * dy));
    const rest = 90;
    const f = (0.02 * alpha * (d - rest));
    const fx = (dx / d) * f;
    const fy = (dy / d) * f;
    a.vx += fx;
    a.vy += fy;
    b.vx -= fx;
    b.vy -= fy;
  }
  for (const node of nodes) {
    node.vx += (300 - node.x) * 0.002 * alpha;
    node.vy += (220 - node.y) * 0.002 * alpha;
    if (node.pinned) {
      node.vx = 0;
      node.vy = 0;
      continue;
    }
    node.vx *= 0.85;
    node.vy *= 0.85;
    node.x += Math.max(-30, Math.min(30, node.vx));
    node.y += Math.max(-30, Math.min(30, node.vy));
  }
}

export function GraphScreen(props: { onOpenAutonomous?: () => void }) {
  const [tasks, setTasks] = useState<V2TaskLite[]>([]);
  const [taskId, setTaskId] = useState("");
  const [mode, setMode] = useState<ViewMode>("exploration");
  const [nodes, setNodes] = useState<GraphNode[]>([]);
  const [goals, setGoals] = useState<GraphGoal[]>([]);
  const [edges, setEdges] = useState<Array<{ src: string; dst: string; edge: string }>>([]);
  const [anchors, setAnchors] = useState<Record<string, string[]>>({});
  const [coverage, setCoverage] = useState<CoverageRow[]>([]);
  const [counts, setCounts] = useState<{ tested: number; untested: number; out_of_scope: number } | null>(null);
  const [selected, setSelected] = useState<{ kind: string; title: string; detail: Array<[string, string]> } | null>(null);
  const [traces, setTraces] = useState<GraphTrace[]>([]);
  const [hidden, setHidden] = useState<Record<string, boolean>>({});
  const [error, setError] = useState("");
  // Corpus import (reference parity): paste a list, preview, then import.
  const [corpusText, setCorpusText] = useState("");
  const [corpusContain, setCorpusContain] = useState("");
  const [corpusOpen, setCorpusOpen] = useState(false);
  const [corpusBusy, setCorpusBusy] = useState(false);
  const [corpusReport, setCorpusReport] = useState<CorpusReport | null>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const simRef = useRef<SimNode[]>([]);
  const edgeRef = useRef<Array<[number, number]>>([]);
  const alphaRef = useRef(1);
  // Last known positions per node id: the graph polls every 2.5s, and a
  // naive rebuild re-randomizes every dot's position each poll - the canvas
  // becomes unreadable motion. Positions persist across polls instead; only
  // NEW nodes get a fresh random spot.
  const posRef = useRef<Map<string, { x: number; y: number }>>(new Map());
  const rafRef = useRef(0);

  const refresh = useCallback(async () => {
    if (!taskId) return;
    try {
      if (mode === "exploration") {
        const g = await api.graphExploration(taskId);
        setNodes(g.nodes ?? []);
        setGoals(g.goals ?? []);
        setEdges(g.edges ?? []);
        setAnchors(g.anchors ?? {});
      } else {
        const c = await api.graphCoverage(taskId);
        setCoverage(c.rows ?? []);
        setCounts(c.counts ?? null);
      }
      setError("");
    } catch (e) {
      setError(String(e));
    }
  }, [taskId, mode]);

  // task list once, then graph data on task/mode change + a slow poll so a
  // running task fills the canvas live (the engine is event-driven; polling
  // keeps the console honest about freshness without websockets)
  useEffect(() => {
    api.v2Tasks().then((ts) => {
      setTasks(ts);
      if (!taskId && ts.length > 0) setTaskId(ts[0].id);
    }).catch(() => { /* v2 off */ });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => {
    void refresh();
    const t = setInterval(() => void refresh(), 2500);
    return () => clearInterval(t);
  }, [refresh]);

  // rebuild the simulation whenever the data or filters change
  useEffect(() => {
    let sims: SimNode[];
    let simEdges: Array<[number, number]>;
    if (mode === "exploration") {
      const visible: Array<{ id: string; title: string; kind: string; pinned?: boolean }> = [
        ...goals.filter(() => !hidden["goal"]).map((g) => ({ id: g.id, title: g.title, kind: "goal", pinned: true })),
        ...nodes.filter((n) => !hidden[n.kind]).map((n) => ({ id: n.id, title: n.title, kind: n.kind })),
      ];
      const index = new Map<string, number>();
      sims = visible.map((item, i) => {
        index.set(item.id, i);
        const prev = posRef.current.get(item.id);
        const x = prev ? prev.x : 300 + (Math.random() - 0.5) * 160;
        const y = prev ? prev.y : 220 + (Math.random() - 0.5) * 120;
        posRef.current.set(item.id, { x, y });
        return {
          id: item.id,
          label: item.title.length > 28 ? item.title.slice(0, 27) + "…" : item.title,
          kind: item.kind,
          x,
          y,
          vx: 0,
          vy: 0,
          pinned: item.pinned,
        };
      });
      simEdges = edges
        .map((e) => [index.get(e.src), index.get(e.dst)] as [number | undefined, number | undefined])
        .filter(([a, b]) => a !== undefined && b !== undefined) as Array<[number, number]>;
      // anchors inform the inspector, not the layout: a fact stays with the
      // force cloud and the inspector names the assets it observed
      void anchors;
    } else {
      const visible = coverage.filter((r) => !hidden[r.state] && !hidden[r.asset.kind]);
      const index = new Map<string, number>();
      sims = visible.map((r, i) => {
        index.set(r.asset.id, i);
        const prev = posRef.current.get(r.asset.id);
        const x = prev ? prev.x : 300 + (Math.random() - 0.5) * 200;
        const y = prev ? prev.y : 220 + (Math.random() - 0.5) * 140;
        posRef.current.set(r.asset.id, { x, y });
        return {
          id: r.asset.id,
          label: r.asset.value.length > 30 ? r.asset.value.slice(0, 29) + "…" : r.asset.value,
          kind: r.state,
          x,
          y,
          vx: 0,
          vy: 0,
          pinned: false,
        };
      });
      // parent links give the asset graph its shape
      simEdges = visible
        .map((r, i) => (r.asset.parent_id && index.has(r.asset.parent_id) ? [index.get(r.asset.parent_id)!, i] as [number, number] : null))
        .filter(Boolean) as Array<[number, number]>;
    }
    simRef.current = sims;
    edgeRef.current = simEdges;
    alphaRef.current = 1;
    // Prune positions for nodes that left the view (filters, deleted
    // assets): the map must not grow over a long campaign.
    const live = new Set(sims.map((s) => s.id));
    for (const id of posRef.current.keys()) {
      if (!live.has(id)) posRef.current.delete(id);
    }
  }, [mode, nodes, goals, edges, coverage, hidden]);

  // render loop: run the simulation hot for ~2s after each data change, then
  // idle (the RAF continues to redraw for hover/selection feedback)
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const draw = () => {
      const ctx = canvas.getContext("2d");
      if (ctx) {
        canvas.width = canvas.clientWidth * devicePixelRatio;
        canvas.height = canvas.clientHeight * devicePixelRatio;
        ctx.scale(devicePixelRatio, devicePixelRatio);
        const cw = canvas.clientWidth;
        const ch = canvas.clientHeight;
        const alpha = alphaRef.current;
        if (alpha > 0.005) {
          tick(simRef.current, edgeRef.current, alpha);
          alphaRef.current = alpha * 0.985;
          // Persist the sim's own motion: the next data poll rebuilds the
          // node list, and every node keeps the position it settled at.
          for (const node of simRef.current) {
            posRef.current.set(node.id, { x: node.x, y: node.y });
          }
        }
        ctx.clearRect(0, 0, cw, ch);
        const styles = getComputedStyle(canvas);
        const lineColor = styles.getPropertyValue("--line") || "#333";
        const textColor = styles.getPropertyValue("--muted") || "#888";
        // edges
        for (const [i, j] of edgeRef.current) {
          const a = simRef.current[i];
          const b = simRef.current[j];
          if (!a || !b) continue;
          ctx.strokeStyle = lineColor;
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
          ctx.stroke();
        }
        // nodes
        for (const node of simRef.current) {
          const r = NODE_RADIUS[node.kind] ?? 6;
          const sel = selected?.title === node.label && selected.kind === node.kind;
          ctx.beginPath();
          ctx.arc(node.x, node.y, r + (sel ? 3 : 0), 0, Math.PI * 2);
          ctx.fillStyle = colorFor(node.kind);
          ctx.fill();
          if (node.pinned) {
            ctx.strokeStyle = lineColor;
            ctx.stroke();
          }
          ctx.fillStyle = textColor;
          ctx.font = "10px ui-sans-serif, system-ui";
          ctx.textAlign = "center";
          ctx.fillText(node.label, node.x, node.y + r + 11);
        }
      }
      rafRef.current = requestAnimationFrame(draw);
    };
    rafRef.current = requestAnimationFrame(draw);
    return () => cancelAnimationFrame(rafRef.current);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected]);

  const pick = (ev: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const x = ev.clientX - rect.left;
    const y = ev.clientY - rect.top;
    let best: SimNode | null = null;
    let bestD = 400;
    for (const node of simRef.current) {
      const d = (node.x - x) ** 2 + (node.y - y) ** 2;
      if (d < bestD) {
        bestD = d;
        best = node;
      }
    }
    if (!best) {
      setSelected(null);
      setTraces([]);
      return;
    }
    if (mode === "exploration") {
      const node = nodes.find((n) => n.id === best.id);
      const goal = goals.find((g) => g.id === best.id);
      const detail: Array<[string, string]> = [];
      if (node) {
        detail.push(["kind", node.kind], ["status", node.status || "-"], ["by", node.created_by || "-"], ["at", new Date(node.created_at).toLocaleString()]);
        if (node.body) detail.push(["body", node.body]);
        const anchored = anchors[node.id] ?? [];
        if (anchored.length > 0) detail.push(["anchored assets", String(anchored.length)]);
      } else if (goal) {
        detail.push(["kind", "goal"], ["status", goal.status], ["at", new Date(goal.created_at).toLocaleString()]);
      }
      setSelected({ kind: "kind" in (node ?? {}) ? (node as GraphNode).kind : "goal", title: best.label, detail });
      // acceptance: click an intent → see its traces
      if (node?.kind === "intent") {
        api.taskTraces(taskId).then((r) => setTraces((r.traces ?? []).filter((t) => t.intent_id === node.id))).catch(() => setTraces([]));
      } else {
        setTraces([]);
      }
    } else {
      const row = coverage.find((r) => r.asset.id === best.id);
      if (!row) return;
      const a: GraphAsset = row.asset;
      setSelected({
        kind: row.state,
        title: a.value,
        detail: [
          ["kind", a.kind],
          ["coverage", row.state],
          ["dedup key", a.dedup_key || "-"],
          ["last intent", row.last_intent_id ? row.last_intent_id.slice(0, 8) : "-"],
          ["updated", row.updated_at ? new Date(row.updated_at).toLocaleString() : "-"],
        ],
      });
      setTraces([]);
    }
  };

  const header = (
    <header className="page-head">
      <div>
        <h2>{mode === "exploration" ? "Exploration graph" : "Coverage"}</h2>
        <p className="muted small">
          {mode === "exploration"
            ? "What the engine actually explored for this task - goals, worker intents, facts, findings and hints, wired by the planner's edges."
            : "Every asset the company graph knows, colored by what this task did to it. Untested is the honest default."}
        </p>
      </div>
    </header>
  );

  const legendKinds = mode === "exploration"
    ? ["goal", "intent", "fact", "finding", "hint"]
    : ["tested", "untested", "out_of_scope"];

  // Todolist rows: goals in planner order, with their blocker names and the
  // intents the engine spawned from each goal (the spawns edges). The gate is
  // program-owned: a goal whose dependency is not proved cannot start, so the
  // panel names the blocker instead of guessing.
  const goalByID = new Map(goals.map((g) => [g.id, g]));
  const blockersOf = (g: GraphGoal) => (g.depends_on ?? []).filter((id) => goalByID.get(id)?.status !== "proved");
  const intentsOf = (goalID: string) => edges
    .filter((e) => e.edge === "spawns" && e.src === goalID)
    .map((e) => nodes.find((n) => n.id === e.dst))
    .filter((n): n is GraphNode => Boolean(n));
  const provedGoals = goals.filter((g) => g.status === "proved").length;
  const todolist = mode === "exploration" ? (
    <div className="panel panel-pad" style={{ marginTop: 16 }}>
      <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", gap: 12 }}>
        <h3 style={{ margin: 0 }}>Todolist</h3>
        <span className="muted small">
          {goals.length === 0 ? "empty" : `${provedGoals} of ${goals.length} proved`}
        </span>
      </div>
      {goals.length === 0 ? (
        <p className="muted small" style={{ marginBottom: 0 }}>
          The planner has not decomposed this task yet. Goals appear here in the order it queued them,
          with the prerequisites that keep each one gated.
        </p>
      ) : (
        <ol style={{ listStyle: "none", margin: "10px 0 0", padding: 0, display: "grid", gap: 8 }}>
          {goals.map((g, i) => {
            const blockers = blockersOf(g);
            const spawned = intentsOf(g.id);
            const done = spawned.filter((n) => n.status === "done").length;
            const state = g.status === "proved" ? "proved" : g.status === "abandoned" ? "abandoned" : blockers.length > 0 ? "blocked" : "ready";
            const tone = state === "proved" ? "var(--ok)" : state === "abandoned" ? "var(--muted)" : state === "blocked" ? "var(--crit)" : "var(--warn)";
            return (
              <li
                key={g.id}
                style={{ display: "grid", gridTemplateColumns: "auto minmax(0, 1fr) auto", gap: 10, alignItems: "start", borderTop: i === 0 ? "none" : "1px solid var(--line)", paddingTop: i === 0 ? 0 : 8 }}
              >
                <span className="mono small muted" style={{ minWidth: 22 }}>{String(i + 1).padStart(2, "0")}</span>
                <div style={{ minWidth: 0 }}>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
                    <span style={{ width: 8, height: 8, borderRadius: 8, background: tone, display: "inline-block" }} />
                    <b>{g.title}</b>
                    <span className="chip" style={{ color: tone }}>{state}</span>
                  </div>
                  {g.body && <div className="muted small" style={{ marginTop: 2 }}>{g.body}</div>}
                  {(g.depends_on ?? []).length > 0 && (
                    <div className="muted small" style={{ marginTop: 4 }}>
                      after: {(g.depends_on ?? []).map((id) => goalByID.get(id)?.title ?? id).join(", ")}
                      {blockers.length > 0 ? ` (${blockers.length} still open)` : ""}
                    </div>
                  )}
                </div>
                <span className="muted small mono" title="intents spawned from this goal">
                  {spawned.length === 0 ? "no intents" : `${done}/${spawned.length} intents`}
                </span>
              </li>
            );
          })}
        </ol>
      )}
    </div>
  ) : null;

  // Corpus import: the same canonicalization a worker's observation goes
  // through, with a dry run that never writes.
  const importCorpus = async (dryRun: boolean) => {
    if (!taskId || !corpusText.trim()) return;
    setCorpusBusy(true);
    setError("");
    try {
      const contain = corpusContain.split(",").map((c) => c.trim()).filter(Boolean);
      setCorpusReport(await api.importAssets(taskId, { text: corpusText, contain, dry_run: dryRun }));
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    } finally {
      setCorpusBusy(false);
    }
  };

  const corpusPanel = taskId ? (
    <div className="panel panel-pad" style={{ marginTop: 16 }}>
      <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", gap: 12 }}>
        <h3 style={{ margin: 0 }}>Import assets</h3>
        <button className="btn-back small" onClick={() => setCorpusOpen((v) => !v)}>
          {corpusOpen ? "Hide" : "Open"}
        </button>
      </div>
      {corpusOpen && (
        <>
          <p className="muted small" style={{ margin: "6px 0 8px" }}>
            One asset per line (subdomain sweep, amass output, scope sheet). Lines are canonicalized
            exactly like a worker's observations, duplicates collapse, and a host allowlist drops
            anything outside the engagement. Preview writes nothing.
          </p>
          <textarea
            value={corpusText}
            onChange={(e) => setCorpusText(e.target.value)}
            placeholder={"app.example.com\nhttps://app.example.com:8443/protected\n# comments are ignored"}
            rows={5}
            style={{ width: "100%", fontFamily: "var(--mono, monospace)" }}
          />
          <div style={{ display: "flex", gap: 8, marginTop: 8, alignItems: "end", flexWrap: "wrap" }}>
            <label className="set-card-label" style={{ minWidth: 260 }}>
              <span>Contain to hosts <span className="muted">(comma separated)</span></span>
              <input value={corpusContain} onChange={(e) => setCorpusContain(e.target.value)} placeholder="example.com, example.org" />
            </label>
            <button className="btn-back" disabled={corpusBusy || !corpusText.trim()} onClick={() => void importCorpus(true)}>
              Preview
            </button>
            <button className="btn-primary" disabled={corpusBusy || !corpusText.trim()} onClick={() => void importCorpus(false)}>
              Import
            </button>
          </div>
          {corpusReport && (
            <div style={{ marginTop: 10 }}>
              <p className="mono small" style={{ margin: 0 }}>
                {corpusReport.dry_run ? "preview: " : "imported: "}
                {corpusReport.created} new, {corpusReport.duplicate} duplicate, {corpusReport.contained} contained,
                {" "}{corpusReport.invalid} invalid of {corpusReport.total}
              </p>
              {(corpusReport.lines ?? [])
                .filter((l) => l.state !== "created")
                .map((l) => (
                  <div key={l.line} className="muted small mono" style={{ marginTop: 2 }}>
                    line {l.line} {l.state}: {l.raw}{l.reason ? ` (${l.reason})` : ""}
                  </div>
                ))}
            </div>
          )}
        </>
      )}
    </div>
  ) : null;

  return (
    <>
      {header}
      {error && <div className="panel err mono small" style={{ marginBottom: 14 }}>{error}</div>}
      <div className="panel panel-pad" style={{ marginBottom: 16 }}>
        <div className="form-2" style={{ alignItems: "end" }}>
          <label className="set-card-label">
            Task
            <select value={taskId} onChange={(e) => { setTaskId(e.target.value); setSelected(null); setTraces([]); }}>
              {tasks.length === 0 && <option value="">no v2 tasks yet</option>}
              {tasks.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.id.slice(0, 8)} · {t.target} · {t.status}
                </option>
              ))}
            </select>
          </label>
          <div style={{ display: "flex", gap: 8 }}>
            <button className={`btn-secondary${mode === "exploration" ? " active" : ""}`} onClick={() => setMode("exploration")}>Exploration</button>
            <button className={`btn-secondary${mode === "coverage" ? " active" : ""}`} onClick={() => setMode("coverage")}>Coverage</button>
          </div>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 10 }}>
          {legendKinds.map((k) => (
            <button
              key={k}
              className="chip"
              style={{ cursor: "pointer", opacity: hidden[k] ? 0.4 : 1, display: "inline-flex", alignItems: "center", gap: 6 }}
              onClick={() => setHidden((h) => ({ ...h, [k]: !h[k] }))}
              title="click to filter"
            >
              <span style={{ width: 8, height: 8, borderRadius: 8, background: colorFor(k), display: "inline-block" }} />
              {k}
            </button>
          ))}
          {mode === "coverage" && counts && (
            <span className="muted small" style={{ marginLeft: "auto" }}>
              {counts.tested} tested · {counts.untested} untested · {counts.out_of_scope} out of scope
            </span>
          )}
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) 300px", gap: 16, alignItems: "start" }}>
        <div className="panel" style={{ position: "relative" }}>
          <canvas
            ref={canvasRef}
            onClick={pick}
            style={{ width: "100%", height: 460, display: "block", cursor: "pointer" }}
            aria-label="graph canvas"
          />
          {tasks.length === 0 && (
            <div className="empty-block" style={{ position: "absolute", inset: 0 }}>
              <b>No campaign to map yet</b>
              <p className="muted small">
                The graph draws itself from an autonomous task: its goal, each worker's intent,
                the facts it asserts, the findings it proves and the hints it leaves behind.
              </p>
              {props.onOpenAutonomous && (
                <button className="btn-secondary" onClick={props.onOpenAutonomous}>Open Autonomous</button>
              )}
            </div>
          )}
        </div>
        <div className="panel panel-pad">
          {selected ? (
            <>
              <h3 style={{ marginTop: 0 }}>{selected.title}</h3>
              <dl className="small" style={{ display: "grid", gridTemplateColumns: "auto 1fr", gap: "4px 12px" }}>
                {selected.detail.map(([k, v]) => (
                  <div key={k} style={{ display: "contents" }}>
                    <dt className="muted">{k}</dt>
                    <dd style={{ margin: 0, wordBreak: "break-word" }}>{v}</dd>
                  </div>
                ))}
              </dl>
              {traces.length > 0 && (
                <div style={{ marginTop: 12 }}>
                  <h4>Traces ({traces.length})</h4>
                  {traces.slice(0, 12).map((t) => (
                    <div key={t.id} className="mono small muted" style={{ borderTop: "1px solid var(--line)", padding: "4px 0", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      #{t.step} [{t.kind}{t.tool ? ` · ${t.tool}` : ""}] {typeof t.payload === "string" ? t.payload : JSON.stringify(t.payload ?? "")}
                    </div>
                  ))}
                </div>
              )}
            </>
          ) : (
            <p className="muted small">Click a node for its detail{mode === "exploration" ? " - intents also show their worker traces." : "."}</p>
          )}
        </div>
      </div>
      {todolist}
      {corpusPanel}
    </>
  );
}
