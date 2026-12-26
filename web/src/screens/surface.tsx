import { useCallback, useEffect, useMemo, useState } from "react";
import { api, type SurfaceEdge, type SurfaceGraph, type SurfaceNode, type V2TaskLite } from "../api";
import { ReportDrawer } from "../components/report";

// Session Surface: a workflow chart of what the AI did on one task and how
// it led to vulnerabilities. Nodes flow left to right: goals spawn intents,
// intents yield findings, findings land on assets and carry bound proof.
// Every edge is provenance from the projection endpoint (nothing
// inferred). Clicking a node opens the inspector; every vulnerability
// carries a fix recommendation and a source chip (tool | ai | catalog |
// generic); AI text renders as plain text.

const SOURCE_LABELS: Record<string, string> = {
  tool: "tool fix",
  ai: "AI suggestion",
  catalog: "curated",
  generic: "general guidance",
};

const EDGE_COLORS: Record<string, string> = {
  spawns: "var(--edge-spawns)",
  yields: "var(--edge-yields)",
  found_on: "var(--edge-found-on)",
  evidenced_by: "var(--edge-evidenced-by)",
};

const EDGE_LABELS: Record<string, string> = {
  spawns: "spawns",
  yields: "reported",
  found_on: "found on",
  evidenced_by: "proved by",
};

// ---- layout ---------------------------------------------------------------

// Columns, left to right: the campaign's story. A proof node hangs off its
// finding; an asset hangs off the intents/findings that touched it.
const COLUMNS: Array<{ key: "work" | "vuln" | "asset" | "proof"; title: string; hint: string; x: number; w: number }> = [
  { key: "work", title: "AI work", hint: "goals → the intents that chased them", x: 16, w: 264 },
  { key: "vuln", title: "Vulnerabilities", hint: "every one carries a fix", x: 356, w: 264 },
  { key: "asset", title: "Assets", hint: "what the work touched", x: 696, w: 240 },
  { key: "proof", title: "Proof", hint: "bound exchanges", x: 976, w: 190 },
];

const NODE_H = 92;  // layout slot: card (70) + gap; fixed so no measuring
const CARD_H = 70;  // the card's own fixed height (content clips inside)
const HEADER_H = 30;
const PAD_Y = 14;

function nodeColumn(n: SurfaceNode): "work" | "vuln" | "asset" | "proof" {
  if (n.lane === "work") return "work";
  if (n.lane === "assets") return "asset";
  if (n.kind === "proof") return "proof";
  return "vuln";
}

function sevRank(sev?: string) {
  switch (sev) {
    case "critical":
      return 0;
    case "high":
      return 1;
    case "medium":
      return 2;
    case "low":
      return 3;
    default:
      return 4;
  }
}

type Layout = {
  pos: Map<string, { x: number; y: number; w: number }>;
  height: number;
};

// layoutNodes stacks each column top-down, then relaxes the order once so
// connected nodes sit closer together (fewer crossings in the drawn edges).
function layoutNodes(nodes: SurfaceNode[], edges: SurfaceEdge[]): Layout {
  const colOf = new Map<string, "work" | "vuln" | "asset" | "proof">();
  const cols: Record<string, SurfaceNode[]> = { work: [], vuln: [], asset: [], proof: [] };
  for (const n of nodes) {
    const c = nodeColumn(n);
    colOf.set(n.id, c);
    cols[c].push(n);
  }
  // base order per column
  cols.work.sort((a, b) => (a.kind === b.kind ? a.label.localeCompare(b.label) : a.kind === "goal" ? -1 : 1));
  cols.vuln.sort((a, b) => sevRank(a.severity) - sevRank(b.severity) || a.label.localeCompare(b.label));
  cols.asset.sort((a, b) => a.label.localeCompare(b.label));
  cols.proof.sort((a, b) => a.label.localeCompare(b.label));

  // neighbors for the relaxation pass
  const neighbors = new Map<string, string[]>();
  for (const e of edges) {
    (neighbors.get(e.from) ?? neighbors.set(e.from, []).get(e.from)!).push(e.to);
    (neighbors.get(e.to) ?? neighbors.set(e.to, []).get(e.to)!).push(e.from);
  }

  // two passes: order each column by the mean center-y of its neighbors
  let order: Record<string, SurfaceNode[]> = cols;
  let pos = place(order);
  for (let pass = 0; pass < 2; pass++) {
    const next: Record<string, SurfaceNode[]> = { work: [], vuln: [], asset: [], proof: [] };
    for (const key of ["work", "vuln", "asset", "proof"] as const) {
      const list = order[key];
      const scored = list.map((n, i) => {
        const ns = neighbors.get(n.id) ?? [];
        let sum = 0;
        let count = 0;
        for (const id of ns) {
          const p = pos.get(id);
          if (p) {
            sum += p.y + NODE_H / 2;
            count++;
          }
        }
        const base = i * NODE_H + PAD_Y + NODE_H / 2;
        return { n, key: count > 0 ? sum / count : base, i };
      });
      scored.sort((a, b) => a.key - b.key);
      next[key] = scored.map((s) => s.n);
    }
    order = next;
    pos = place(order);
  }
  const height =
    Math.max(
      ...["work", "vuln", "asset", "proof"].map((k) => order[k].length * NODE_H + PAD_Y * 2),
      320,
    ) + HEADER_H;
  return { pos, height };
}

function place(order: Record<string, SurfaceNode[]>): Map<string, { x: number; y: number; w: number }> {
  const pos = new Map<string, { x: number; y: number; w: number }>();
  for (const col of COLUMNS) {
    order[col.key].forEach((n, i) => {
      pos.set(n.id, { x: col.x, y: PAD_Y + i * NODE_H, w: col.w });
    });
  }
  return pos;
}

// ---- components -----------------------------------------------------------

export function SurfaceScreen() {
  const [tasks, setTasks] = useState<V2TaskLite[] | null>(null);
  const [taskId, setTaskId] = useState("");
  const [graph, setGraph] = useState<SurfaceGraph | null>(null);
  const [selected, setSelected] = useState<string>("");
  const [error, setError] = useState("");
  const [unavailable, setUnavailable] = useState(false);
  const [live, setLive] = useState(true);
  const [view, setView] = useState<"chart" | "table">("chart");
  const [reportOpen, setReportOpen] = useState(false);

  useEffect(() => {
    let alive = true;
    api.v2Tasks()
      .then((ts) => {
        if (!alive) return;
        setTasks(ts);
        setTaskId((cur) => cur || ts[0]?.id || "");
      })
      .catch((e) => {
        if (String(e).includes("503")) setUnavailable(true);
        else setError(String(e));
      });
    return () => { alive = false; };
  }, []);

  const load = useCallback(async (id: string) => {
    if (!id) return;
    try {
      setGraph(await api.taskSurface(id));
      setError("");
    } catch (e) {
      if (String(e).includes("503")) setUnavailable(true);
      else setError(String(e).replace(/^\d+: /, ""));
    }
  }, []);

  useEffect(() => {
    setSelected("");
    void load(taskId);
  }, [taskId, load]);

  useEffect(() => {
    if (!live || !taskId) return;
    const running = graph?.task?.status === "running" || graph?.task?.status === "queued" || graph?.task?.status === "draining";
    if (!running) return;
    const t = setInterval(() => void load(taskId), 5000);
    return () => clearInterval(t);
  }, [live, taskId, graph?.task?.status, load]);

  const nodes = graph?.nodes ?? [];
  const edges = graph?.edges ?? [];
  const byId = useMemo(() => {
    const m = new Map<string, SurfaceNode>();
    nodes.forEach((n) => m.set(n.id, n));
    return m;
  }, [nodes]);
  const selectedNode = selected ? byId.get(selected) : undefined;

  // Findings with a bound proof: an evidenced_by edge means a captured
  // exchange is bound to that finding (the proof card reads it). Findings
  // without one show "no proof bound" instead of a silently empty column.
  const proven = useMemo(() => {
    const s = new Set<string>();
    for (const e of edges) if (e.kind === "evidenced_by") s.add(e.from);
    return s;
  }, [edges]);

  const layout = useMemo(() => layoutNodes(nodes, edges), [nodes, edges]);

  // related: the selected node plus its direct neighbors (edges dim out).
  const related = useMemo(() => {
    const s = new Set<string>();
    if (!selected) return null;
    s.add(selected);
    for (const e of edges) {
      if (e.from === selected) s.add(e.to);
      if (e.to === selected) s.add(e.from);
    }
    return s;
  }, [selected, edges]);

  const chain = useMemo(() => {
    if (!selectedNode) return [] as Array<{ kind: string; label: string; id: string }>;
    const out: Array<{ kind: string; label: string; id: string }> = [];
    const push = (id?: string) => {
      if (!id) return;
      const n = byId.get(id);
      if (n) out.push({ kind: n.kind, label: n.label, id: n.id });
    };
    if (selectedNode.kind === "finding") {
      for (const e of edges) if (e.to === selectedNode.id && e.kind === "yields") push(e.from);
      const intentId = selectedNode.refs?.intent_id;
      if (intentId) {
        for (const e of edges) if (e.to === intentId && e.kind === "spawns") push(e.from);
      }
      for (const e of edges) if (e.from === selectedNode.id && e.kind === "found_on") push(e.to);
      for (const e of edges) if (e.from === selectedNode.id && e.kind === "evidenced_by") push(e.to);
    } else if (selectedNode.kind === "intent") {
      for (const e of edges) if (e.to === selectedNode.id && e.kind === "spawns") push(e.from);
      for (const e of edges) if (e.from === selectedNode.id && e.kind === "yields") push(e.to);
    } else if (selectedNode.kind === "asset") {
      for (const e of edges) if (e.to === selectedNode.id && e.kind === "found_on") push(e.from);
    }
    return out;
  }, [selectedNode, edges, byId]);

  const findings = nodes.filter((n) => n.kind === "finding");

  if (unavailable) {
    return (
      <div className="panel">
        <p><b>The Surface needs the v2 engine (PostgreSQL).</b></p>
        <p className="muted small">Start the console with <span className="mono">ZERQON_DB=postgres</span>; the double-click launcher does this automatically.</p>
      </div>
    );
  }

  return (
    <>
      <header className="page-head">
        <div>
          <h2>Surface</h2>
          <p className="muted small">
            The campaign as a workflow: what the AI did (left) and how it led to vulnerabilities.
            Edges are provenance from the stores - nothing inferred. Click a node for its details
            and fix recommendation.
          </p>
        </div>
        <div className="row-actions">
          <button className="btn-back" disabled={!taskId} onClick={() => setReportOpen(true)}>
            Report
          </button>
          <button className="btn-back" onClick={() => setView(view === "chart" ? "table" : "chart")}>
            {view === "chart" ? "Table view" : "Chart view"}
          </button>
          <button className="btn-back" onClick={() => void load(taskId)}>Refresh</button>
        </div>
      </header>

      {tasks === null && <p className="muted small">loading…</p>}
      {tasks !== null && tasks.length === 0 && (
        <div className="panel">
          <p className="muted small">No v2 tasks yet - run one from <b>Tasks → Autonomous</b> and its Surface appears here.</p>
        </div>
      )}

      {tasks !== null && tasks.length > 0 && (
        <div style={{ marginBottom: 10, display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <select value={taskId} onChange={(e) => setTaskId(e.target.value)} style={{ maxWidth: 420 }}>
            {tasks.map((t) => (
              <option key={t.id} value={t.id}>
                {t.id.slice(0, 8)} · {t.target}{t.status ? ` · ${t.status}` : ""}
              </option>
            ))}
          </select>
          {graph?.task && (
            <span className="muted small">
              {graph.task.mode} · {graph.task.status}
              {graph.counts ? ` · ${graph.counts.findings ?? 0} findings (${graph.counts.verified ?? 0} verified)` : ""}
            </span>
          )}
          <label className="muted small" style={{ display: "flex", gap: 4, alignItems: "center" }}>
            <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} /> follow while running
          </label>
          <span className="muted small" style={{ display: "inline-flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
            {(["spawns", "yields", "found_on", "evidenced_by"] as const).map((k) => (
              <span key={k} style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                <span aria-hidden="true" style={{ display: "inline-block", width: 12, height: 2, borderRadius: 1, background: EDGE_COLORS[k] }} />
                {EDGE_LABELS[k]}
              </span>
            ))}
          </span>
        </div>
      )}

      {error && <p className="chip err" style={{ display: "inline-block", marginBottom: 8 }}>{error}</p>}

      {graph && view === "chart" && (
        <div className="panel" style={{ overflow: "auto", minHeight: "calc(100vh - 170px)", maxHeight: "none", position: "relative" }}>
          <div style={{ position: "relative", width: COLUMNS[COLUMNS.length - 1].x + COLUMNS[COLUMNS.length - 1].w + 16, height: layout.height }}>
            <svg width="100%" height="100%" style={{ position: "absolute", inset: 0, pointerEvents: "none" }}>
              <defs>
                {Object.entries(EDGE_COLORS).map(([k, color]) => (
                  <marker key={k} id={`arrow-${k}`} viewBox="0 0 10 10" refX="9" refY="5"
                    markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                    <path d="M 0 1 L 9 5 L 0 9 z" style={{ fill: color }} />
                  </marker>
                ))}
              </defs>
              {edges.map((e, i) => {
                const a = layout.pos.get(e.from);
                const b = layout.pos.get(e.to);
                if (!a || !b) return null;
                const dim = related ? !(related.has(e.from) && related.has(e.to)) : false;
                const color = EDGE_COLORS[e.kind] ?? "var(--edge-spawns)";
                // anchors track the CARD geometry: right-center of the
                // source card → left-center of the target card; same-column
                // edges (goal → intent) run bottom → top.
                const cy = (p: { y: number }) => p.y + HEADER_H + CARD_H / 2;
                let x1: number, y1: number, x2: number, y2: number;
                if (a.x === b.x) {
                  x1 = a.x + a.w / 2;
                  y1 = a.y + HEADER_H + CARD_H;
                  x2 = b.x + b.w / 2;
                  y2 = b.y + HEADER_H + 1;
                  if (y2 < y1) { // target above: flip the anchors
                    y1 = a.y + HEADER_H + 1;
                    y2 = b.y + HEADER_H + CARD_H;
                  }
                } else {
                  x1 = a.x + a.w;
                  y1 = cy(a);
                  x2 = b.x;
                  y2 = cy(b);
                }
                const mx = (x1 + x2) / 2;
                const d = a.x === b.x
                  ? `M ${x1} ${y1} C ${x1 + 26} ${y1}, ${x2 - 26} ${y2}, ${x2} ${y2}`
                  : `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
                return (
                  <g key={i} opacity={dim ? 0.12 : 1}>
                    <path d={d} fill="none" style={{ stroke: color }} strokeWidth={1.6} markerEnd={`url(#arrow-${e.kind})`} />
                    <path d={d} fill="none" stroke="transparent" strokeWidth={10}>
                      <title>{`${EDGE_LABELS[e.kind] ?? e.kind}`}</title>
                    </path>
                  </g>
                );
              })}
            </svg>
            {COLUMNS.map((col) => (
              <div key={col.key} style={{ position: "absolute", left: col.x, top: 0, width: col.w }}>
                <div className="muted small" style={{ fontWeight: 600, padding: "0 2px 6px" }}>
                  {col.title} <span style={{ fontWeight: 400 }}>· {col.hint}</span>
                </div>
              </div>
            ))}
            {nodes.map((n) => {
              const p = layout.pos.get(n.id);
              if (!p) return null;
              const dim = related ? !related.has(n.id) : false;
              return (
                <div key={n.id} style={{ position: "absolute", left: p.x, top: p.y + HEADER_H, width: p.w, zIndex: 1 }}>
                  <FlowNode n={n} selected={selected === n.id} dim={dim} hasProof={proven.has(n.id)} onSelect={setSelected} />
                </div>
              );
            })}
          </div>
        </div>
      )}

      {graph && view === "table" && (
        <div className="panel">
          <h3>Findings ({findings.length})</h3>
          <div style={{ overflowX: "auto" }}>
            <table style={{ width: "100%" }}>
              <thead>
                <tr><th>severity</th><th>finding</th><th>verdict</th><th>fix</th></tr>
              </thead>
              <tbody>
                {findings.map((n) => (
                  <tr key={n.id} style={{ cursor: "pointer" }} onClick={() => { setSelected(n.id); setView("chart"); }}>
                    <td><span className={sevClass(n.severity)}>{n.severity}</span></td>
                    <td>
                      <b>{n.label}</b>
                      {n.module && <div className="muted small mono">{n.module}</div>}
                    </td>
                    <td className="small">{n.verdict}{n.status && n.status !== "open" ? ` · ${n.status}` : ""}</td>
                    <td className="small">
                      <span className={sourceClass(n.remediation_source)} style={{ marginRight: 6 }}>
                        {SOURCE_LABELS[n.remediation_source ?? ""] ?? n.remediation_source}
                      </span>
                      <span className="muted">{oneLine(n.remediation ?? "").slice(0, 110)}{(n.remediation ?? "").length > 110 ? "…" : ""}</span>
                    </td>
                  </tr>
                ))}
                {findings.length === 0 && <tr><td colSpan={4} className="muted small">No findings yet.</td></tr>}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {reportOpen && taskId && (
        <ReportDrawer
          scanId={taskId}
          title={`Surface report - ${graph?.task?.target ?? taskId.slice(0, 8)}`}
          onClose={() => setReportOpen(false)}
        />
      )}

      {selectedNode && (
        <div className="panel panel-pad" style={{ marginTop: 12 }}>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", marginBottom: 6 }}>
            <b>{selectedNode.label}</b>
            {selectedNode.kind === "finding" && <span className={sevClass(selectedNode.severity)}>{selectedNode.severity}</span>}
            {selectedNode.verdict && <span className="chip">{selectedNode.verdict}</span>}
            {selectedNode.state && <span className="chip muted">{STATE_LABELS[selectedNode.state] ?? selectedNode.state}</span>}
            {selectedNode.owner && <span className="chip info mono">{selectedNode.owner}</span>}
            {selectedNode.kind === "proof" && selectedNode.verify_status && (
              <span className={`chip ${selectedNode.verify_status === "verified" ? "ok" : "muted"}`}>{selectedNode.verify_status}</span>
            )}
            <span className="chip muted">{selectedNode.kind}</span>
            <button className="btn-back small" style={{ marginLeft: "auto" }} onClick={() => setSelected("")}>close</button>
          </div>

          {selectedNode.detail && <p className="small" style={{ whiteSpace: "pre-wrap" }}>{selectedNode.detail}</p>}

          {(selectedNode.started_at || selectedNode.finished_at || selectedNode.created_at) && (
            <p className="muted small">
              {selectedNode.created_at && <>created {new Date(selectedNode.created_at).toLocaleString()} </>}
              {selectedNode.started_at && <>{" · "}started {new Date(selectedNode.started_at).toLocaleString()} </>}
              {selectedNode.finished_at && <>{" · "}finished {new Date(selectedNode.finished_at).toLocaleString()}</>}
            </p>
          )}

          {selectedNode.kind === "finding" && (
            <>
              <h3 style={{ margin: "10px 0 4px" }}>Fix recommendation</h3>
              <div style={{ display: "flex", gap: 6, alignItems: "center", marginBottom: 6, flexWrap: "wrap" }}>
                <span className={sourceClass(selectedNode.remediation_source)}>
                  {SOURCE_LABELS[selectedNode.remediation_source ?? ""] ?? selectedNode.remediation_source}
                </span>
                {selectedNode.module && <span className="muted small mono">{selectedNode.module}</span>}
                {selectedNode.refs?.url && <span className="muted small mono">{selectedNode.refs.url}</span>}
                <button className="btn-back small" onClick={() => void navigator.clipboard?.writeText(selectedNode.remediation ?? "")}>
                  copy
                </button>
              </div>
              <p className="small" style={{ whiteSpace: "pre-wrap" }}>{selectedNode.remediation}</p>
            </>
          )}

          {selectedNode.kind === "proof" && selectedNode.refs?.traffic_id && (
            <>
              <p className="muted small">Traffic exchange <span className="mono">{selectedNode.refs.traffic_id}</span> bound to finding <span className="mono">{selectedNode.refs.finding_id?.slice(0, 8)}</span> - open it on the Traffic screen.</p>
              {selectedNode.quote && (
                <blockquote className="small mono" style={{ margin: "6px 0", whiteSpace: "pre-wrap" }}>
                  {selectedNode.quote}
                </blockquote>
              )}
            </>
          )}

          {chain.length > 0 && (
            <>
              <h3 style={{ margin: "10px 0 4px" }}>Provenance</h3>
              <div className="pchips">
                {chain.map((c) => (
                  <button key={c.id} type="button" className="pchip" onClick={() => setSelected(c.id)}>
                    {c.kind}: {oneLine(c.label).slice(0, 60)}
                  </button>
                ))}
              </div>
            </>
          )}
        </div>
      )}
    </>
  );
}

function sevClass(sev?: string) {
  switch (sev) {
    case "critical":
    case "high":
      return "chip err";
    case "medium":
      return "chip";
    default:
      return "chip muted";
  }
}

function sourceClass(source?: string) {
  switch (source) {
    case "tool":
      return "chip ok";
    case "ai":
      return "chip";
    default:
      return "chip muted";
  }
}

const STATE_LABELS: Record<string, string> = {
  pending: "pending",
  claimed: "running",
  done: "done",
  failed: "failed",
  dead: "dead",
  open: "open",
  proved: "proved",
};

function oneLine(s: string) {
  return s.replace(/\s+/g, " ").trim();
}

function FlowNode(props: { n: SurfaceNode; selected: boolean; dim: boolean; hasProof?: boolean; onSelect: (id: string) => void }) {
  const { n } = props;
  const isFinding = n.kind === "finding";
  // Solid surface (NOT the translucent glass panel): edges run behind the
  // cards, and a see-through card turns every crossing line into noise.
  // Fixed height with clipped text: the layout slot never overflows, so
  // cards can never clamp into each other.
  return (
    <button
      type="button"
      onClick={() => props.onSelect(n.id)}
      style={{
        textAlign: "left",
        cursor: "pointer",
        width: "100%",
        height: CARD_H,
        overflow: "hidden",
        display: "flex",
        flexDirection: "column",
        justifyContent: "center",
        gap: 4,
        padding: "8px 10px",
        background: "var(--surface, #1f1f1f)",
        border: `1px solid ${props.selected ? "var(--acc, #4c9aff)" : "var(--glass-border, #333)"}`,
        borderRadius: 10,
        boxShadow: props.selected ? "var(--card-ring)" : "var(--card-shadow)",
        color: "var(--text, #e6e6e6)",
        opacity: props.dim ? 0.35 : 1,
        transition: "opacity 120ms ease, box-shadow 120ms ease",
      }}
    >
      <div style={{ display: "flex", gap: 5, alignItems: "center", minWidth: 0 }}>
        {isFinding && n.severity && <span className={sevClass(n.severity)}>{n.severity}</span>}
        {isFinding && props.hasProof === false && <span className="chip muted">no proof bound</span>}
        {n.kind === "intent" && n.owner && <span className="chip info mono">{n.owner}</span>}
        {n.kind === "intent" && n.state && <span className="chip muted">{STATE_LABELS[n.state] ?? n.state}</span>}
        {n.kind === "goal" && <span className="chip muted">goal</span>}
        {n.kind === "proof" && <span className="chip ok">proof</span>}
        <b className="small" style={{ lineHeight: 1.25, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
          {oneLine(n.label)}
        </b>
      </div>
      {isFinding ? (
        <div className="muted small" style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
          <span className={sourceClass(n.remediation_source)}>{SOURCE_LABELS[n.remediation_source ?? ""] ?? n.remediation_source}</span>{" "}
          {oneLine(n.remediation ?? "")}
        </div>
      ) : n.kind === "asset" ? (
        <div className="muted small mono" style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
          {n.kind}
        </div>
      ) : n.kind === "proof" && n.refs?.traffic_id ? (
        <div className="muted small mono" style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
          traffic {n.refs.traffic_id.slice(0, 8)}
        </div>
      ) : n.detail ? (
        <div className="muted small" style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
          {oneLine(n.detail)}
        </div>
      ) : null}
    </button>
  );
}
