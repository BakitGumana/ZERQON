import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Panel,
  Position,
  ReactFlow,
  ReactFlowProvider,
  type Edge as RFEdge,
  type Node as RFNode,
  type NodeProps,
  useEdgesState,
  useNodesInitialized,
  useNodesState,
  useReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { api, type SurfaceEdge, type SurfaceGraph, type SurfaceNode, type V2TaskLite } from "../api";
import { ReportDrawer } from "../components/report";

// Session Surface: a workflow graph of what the AI did on one task and how
// it led to vulnerabilities, drawn on a React Flow canvas (drag nodes, pan /
// zoom, minimap, fit view). Nodes flow left to right: goals spawn intents,
// intents yield findings, findings land on assets and carry bound proof.
// Every edge is provenance from the projection endpoint (nothing inferred).
// Clicking a node opens its detail drawer; every vulnerability carries a fix
// recommendation and a source chip (tool | ai | catalog | generic); AI text
// renders as plain text.

const SOURCE_LABELS: Record<string, string> = {
  tool: "tool fix",
  ai: "AI suggestion",
  catalog: "curated",
  generic: "general guidance",
};

type EdgeKind = "spawns" | "yields" | "found_on" | "evidenced_by" | "informed";

const EDGE_LABELS: Record<EdgeKind, string> = {
  spawns: "spawns",
  yields: "reported",
  found_on: "found on",
  evidenced_by: "proved by",
  informed: "fed the plan",
};

// Card identity: each kind pulls its color from the same theme-aware token
// the legend dot and minimap already use (CSS kind-* classes in styles.css).
// Asset nodes carry their real kind (endpoint, subdomain, ip, ...) - they all
// take the asset grey.
const KIND_CLASS: Record<string, string> = {
  decision: "decision",
  goal: "goal",
  intent: "intent",
  finding: "finding",
  proof: "proof",
  report: "report",
  root_domain: "asset",
  subdomain: "asset",
  ip: "asset",
  service: "asset",
  app: "asset",
  endpoint: "asset",
};

// Theme-aware colors: React Flow markers/minimap need resolved color values
// (SVG presentation attributes do not accept var()), so read the CSS custom
// properties off the root and refresh when the theme flips.
type Palette = Record<EdgeKind | "goal" | "intent" | "finding" | "asset" | "proof" | "plan" | "report", string>;

const PALETTE_VARS: Record<keyof Palette, string> = {
  spawns: "--edge-spawns",
  yields: "--edge-yields",
  found_on: "--edge-found-on",
  evidenced_by: "--edge-evidenced-by",
  informed: "--g-hint", // the feedback line flows into a plan card: planner color
  goal: "--g-goal",
  intent: "--g-intent",
  finding: "--g-finding",
  asset: "--g-out",
  proof: "--edge-evidenced-by",
  plan: "--g-hint",
  report: "--g-fact",
};

const PALETTE_FALLBACK: Palette = {
  spawns: "#8b949e",
  yields: "#d29922",
  found_on: "#4c9aff",
  evidenced_by: "#3fb950",
  informed: "#c39be0",
  goal: "#6cb6ff",
  intent: "#e5a455",
  finding: "#e47474",
  asset: "#9aa3ad",
  proof: "#3fb950",
  plan: "#c39be0",
  report: "#4ead83",
};

function readPalette(): Palette {
  const cs = getComputedStyle(document.documentElement);
  const out = { ...PALETTE_FALLBACK };
  for (const k of Object.keys(PALETTE_VARS) as Array<keyof Palette>) {
    const v = cs.getPropertyValue(PALETTE_VARS[k]).trim();
    if (v) out[k] = v;
  }
  return out;
}

function usePalette(): Palette {
  const [palette, setPalette] = useState<Palette>(readPalette);
  useEffect(() => {
    const obs = new MutationObserver(() => setPalette(readPalette()));
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme", "class", "style"] });
    return () => obs.disconnect();
  }, []);
  return palette;
}

// ---- wave layout ------------------------------------------------------------
// The whiteboard reads as a campaign timeline: each wave is one planning
// cycle - plan > goal > workers > findings > assets - laid left to right.
// A wave's findings feed the NEXT wave's plan (the informed edges the
// projection draws), so the story grows rightward wave by wave instead of
// stacking everything into shared columns.

type WaveColumnKey = "plan" | "goal" | "intent" | "finding" | "asset" | "proof";

const WAVE_COLUMNS: Record<WaveColumnKey, { x: number; w: number }> = {
  plan: { x: 0, w: 230 },
  goal: { x: 290, w: 264 },
  intent: { x: 610, w: 264 },
  finding: { x: 930, w: 264 },
  asset: { x: 1250, w: 240 },
  proof: { x: 1560, w: 190 },
};
// ~60px between columns: edge labels and arrowheads need clear air so an
// edge's start and end card are readable at a glance.
const WAVE_STRIDE = 1810;
const REPORT_GAP = 70;

const NODE_H = 112; // layout slot: card (70) + 42px of air so stacked cards never blur together
const CARD_H = 70; // the card's own fixed height (content clips inside)
const PAD_Y = 16;
const REPORT_W = 200;

function ts(s?: string): number {
  return s ? Date.parse(s) : 0;
}

function waveColumn(n: SurfaceNode): WaveColumnKey {
  if (n.kind === "decision") return "plan";
  if (n.kind === "goal") return "goal";
  if (n.kind === "intent") return "intent";
  if (n.kind === "finding") return "finding";
  if (n.kind === "proof") return "proof";
  return "asset"; // every asset kind
}

type Placement = { x: number; y: number; w: number };

// layoutNodes assigns each node a wave and stacks it chronologically inside
// its (wave, column) slot:
//   - decisions: a decision that follows NEW findings (the informed edges)
//     opens the next wave - that is the feedback moment the story shows.
//   - goals/intents: the wave of the decision that created them (by time).
//   - findings: the wave of the intent that reported them, so a wave keeps
//     everything its workers found together.
//   - assets/proofs: the wave of the finding they belong to.
//   - the report end-cap sits past the last wave's proof column.
function layoutNodes(nodes: SurfaceNode[], edges: SurfaceEdge[]): Map<string, Placement> {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const decisions = nodes
    .filter((n) => n.kind === "decision")
    .sort((a, b) => ts(a.created_at) - ts(b.created_at));
  const findings = nodes.filter((n) => n.kind === "finding");

  // Decision waves: fed decisions (new findings arrived since the previous
  // decision) bump the wave counter - the timeline's chapters.
  const decisionWave = new Map<string, number>();
  let prev = 0;
  let wave = 0;
  for (const d of decisions) {
    const t = ts(d.created_at);
    if (findings.some((f) => {
      const ft = ts(f.created_at);
      return ft > prev && ft <= t;
    })) {
      wave++;
    }
    decisionWave.set(d.id, wave);
    prev = t;
  }
  const waveAtTime = (t: number): number => {
    let w = 0;
    for (const d of decisions) {
      if (ts(d.created_at) <= t) w = decisionWave.get(d.id) ?? 0;
      else break;
    }
    return w;
  };

  const nodeWave = new Map<string, number>();
  const setWaveFromSource = (n: SurfaceNode, srcId?: string) => {
    const src = srcId ? byId.get(srcId) : undefined;
    nodeWave.set(n.id, src ? nodeWave.get(src.id) ?? 0 : 0);
  };
  for (const n of nodes) {
    switch (n.kind) {
      case "decision":
        nodeWave.set(n.id, decisionWave.get(n.id) ?? 0);
        break;
      case "goal":
      case "intent":
        nodeWave.set(n.id, waveAtTime(ts(n.created_at)));
        break;
      // findings/assets/proofs resolve in later passes (their source node
      // must already have a wave).
    }
  }
  for (const n of findings) {
    setWaveFromSource(n, n.refs?.intent_id);
    if (!n.refs?.intent_id) nodeWave.set(n.id, waveAtTime(ts(n.created_at)));
  }
  for (const n of nodes) {
    if (n.kind !== "asset" && n.kind !== "proof") continue;
    const e = edges.find((e2) => e2.to === n.id && (e2.kind === "found_on" || e2.kind === "evidenced_by"));
    setWaveFromSource(n, e?.from);
  }

  let maxWave = 0;
  nodeWave.forEach((w) => {
    if (w > maxWave) maxWave = w;
  });

  // Stack each (wave, column) chronologically, then place.
  const stacks = new Map<string, number>();
  const pos = new Map<string, Placement>();
  const order = [...nodes].sort((a, b) => ts(a.created_at) - ts(b.created_at));
  for (const n of order) {
    if (n.kind === "report") {
      const px = maxWave * WAVE_STRIDE + WAVE_COLUMNS.proof.x + WAVE_COLUMNS.proof.w + REPORT_GAP;
      pos.set(n.id, { x: px, y: PAD_Y, w: REPORT_W });
      continue;
    }
    const col = waveColumn(n);
    const w = nodeWave.get(n.id) ?? 0;
    const key = `${w}:${col}`;
    const i = stacks.get(key) ?? 0;
    stacks.set(key, i + 1);
    const base = WAVE_COLUMNS[col];
    pos.set(n.id, { x: w * WAVE_STRIDE + base.x, y: PAD_Y + i * NODE_H, w: base.w });
  }
  return pos;
}

// ---- React Flow node card -------------------------------------------------

type SurfaceNodeData = {
  n: SurfaceNode;
  dim: boolean;
  hasProof: boolean;
};

type SurfaceRFNode = RFNode<SurfaceNodeData, "surface">;

function SurfaceCard({ data, selected }: NodeProps<SurfaceRFNode>) {
  const { n, dim, hasProof } = data;
  const isFinding = n.kind === "finding";
  const isLive = n.kind === "intent" && n.state === "claimed";
  return (
    <div style={{ position: "relative", width: "100%", height: "100%" }}>
      <div
        className={`surface-card kind-${KIND_CLASS[n.kind] ?? "asset"}${selected ? " selected" : ""}${dim ? " dim" : ""}${isLive ? " live" : ""}`}
        aria-label={`${n.kind}: ${n.label}`}
      >
        <div style={{ display: "flex", gap: 5, alignItems: "center", minWidth: 0 }}>
          {isFinding && n.severity && <span className={sevClass(n.severity)}>{n.severity}</span>}
          {isFinding && hasProof === false && <span className="chip muted">no proof bound</span>}
          {n.kind === "intent" && n.owner && <span className="chip info mono">{n.owner}</span>}
          {n.kind === "intent" && n.state && <span className="chip muted">{STATE_LABELS[n.state] ?? n.state}</span>}
          {isLive && <span className="surface-live-dot" aria-hidden="true" />}
          {n.kind === "goal" && <span className="chip muted">{n.created_by === "engine" ? "start" : "goal"}</span>}
          {n.kind === "proof" && <span className="chip ok">proof</span>}
          {n.kind === "decision" && <span className="chip decision">{n.action ?? "decide"}</span>}
          {(n.objectives?.length ?? 0) > 0 && (
            <span className="chip muted">{n.objectives!.length} {n.objectives!.length === 1 ? "intent" : "intents"}</span>
          )}
          {n.kind === "report" && <span className={`chip ${n.state === "written" ? "ok" : "muted"}`}>{n.state === "written" ? "report written" : "report pending"}</span>}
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
        ) : n.kind === "decision" && (n.objectives?.length ?? 0) > 0 ? (
          <div className="muted small" style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
            {oneLine(n.objectives![0])}
          </div>
        ) : n.kind === "report" ? (
          <div className="muted small" style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
            {n.state === "written" ? "auto-written on completion" : "written when the campaign completes"}
          </div>
        ) : n.detail ? (
          <div className="muted small" style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
            {oneLine(n.detail)}
          </div>
        ) : null}
      </div>
      {/* Connection anchors on every side: cross-column edges leave right and
          enter left; same-column goal -> intent edges run bottom -> top. */}
      <Handle type="target" id="t-left" position={Position.Left} isConnectable={false} />
      <Handle type="target" id="t-right" position={Position.Right} isConnectable={false} />
      <Handle type="target" id="t-top" position={Position.Top} isConnectable={false} />
      <Handle type="target" id="t-bottom" position={Position.Bottom} isConnectable={false} />
      <Handle type="source" id="s-left" position={Position.Left} isConnectable={false} />
      <Handle type="source" id="s-right" position={Position.Right} isConnectable={false} />
      <Handle type="source" id="s-top" position={Position.Top} isConnectable={false} />
      <Handle type="source" id="s-bottom" position={Position.Bottom} isConnectable={false} />
    </div>
  );
}

const nodeTypes = { surface: SurfaceCard };

// FitOnce frames the graph as soon as React Flow has measured the nodes
// (nodes are fed after mount, so the fitView prop alone never sees them).
// It lives inside ReactFlow so it remounts with the canvas when the task
// changes; later polls keep the operator's pan/zoom.
function FitOnce() {
  const { fitView } = useReactFlow();
  const initialized = useNodesInitialized();
  const done = useRef(false);
  useEffect(() => {
    if (!initialized || done.current) return;
    done.current = true;
    const raf = requestAnimationFrame(() => {
      void fitView({ padding: 0.08 });
    });
    return () => cancelAnimationFrame(raf);
  }, [initialized, fitView]);
  return null;
}

// ---- canvas ---------------------------------------------------------------

type CanvasProps = {
  nodes: SurfaceNode[];
  edges: SurfaceEdge[];
  selectedId: string;
  onSelect: (id: string) => void;
  proven: Set<string>;
  related: Set<string> | null;
  palette: Palette;
};

// SurfaceCanvas owns the React Flow node/edge state. Positions are preserved
// across graph polls (a live campaign adding intents never makes the canvas
// jump); new nodes land at their computed layout position.
function SurfaceCanvas({ nodes, edges, selectedId, onSelect, proven, related, palette }: CanvasProps) {
  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<SurfaceRFNode>([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<RFEdge>([]);

  const layout = useMemo(() => layoutNodes(nodes, edges), [nodes, edges]);

  useEffect(() => {
    setRfNodes((prev) => {
      const prevPos = new Map(prev.map((p) => [p.id, p.position]));
      return nodes.map((n) => {
        const slot = layout.get(n.id);
        const position = prevPos.get(n.id) ?? { x: slot?.x ?? 0, y: slot?.y ?? 0 };
        return {
          id: n.id,
          type: "surface" as const,
          position,
          draggable: true,
          selectable: true,
          selected: n.id === selectedId,
          style: { width: slot?.w ?? 240, height: CARD_H },
          data: {
            n,
            dim: !!related && !related.has(n.id),
            hasProof: proven.has(n.id),
          },
        } satisfies SurfaceRFNode;
      });
    });
  }, [nodes, layout, selectedId, related, proven, setRfNodes]);

  useEffect(() => {
    setRfEdges(
      edges.map((e, i) => {
        const a = layout.get(e.from);
        const b = layout.get(e.to);
        let sourceHandle = "s-right";
        let targetHandle = "t-left";
        if (a && b) {
          if (a.x === b.x) {
            if (b.y >= a.y) {
              sourceHandle = "s-bottom";
              targetHandle = "t-top";
            } else {
              sourceHandle = "s-top";
              targetHandle = "t-bottom";
            }
          } else if (b.x < a.x) {
            sourceHandle = "s-left";
            targetHandle = "t-right";
          }
        }
        const kind = (e.kind in EDGE_LABELS ? e.kind : "spawns") as EdgeKind;
        const color = palette[kind] ?? PALETTE_FALLBACK.spawns;
        const dim = related ? !(related.has(e.from) && related.has(e.to)) : false;
        return {
          id: `e:${e.kind}:${e.from}->${e.to}:${i}`,
          source: e.from,
          target: e.to,
          sourceHandle,
          targetHandle,
          type: "default",
          animated: true, // every edge flows: the campaign always reads as live
          label: EDGE_LABELS[kind],
          labelShowBg: false,
          labelStyle: { fontSize: 10, fontWeight: 600, fill: color, opacity: dim ? 0.15 : 1 },
          style: { stroke: color, strokeWidth: 1.8, strokeOpacity: dim ? 0.12 : 0.85 },
          markerEnd: { type: MarkerType.ArrowClosed, color, width: 14, height: 14 },
        } satisfies RFEdge;
      }),
    );
  }, [edges, nodes, layout, related, palette, setRfEdges]);

  return (
    <ReactFlow<SurfaceRFNode, RFEdge>
      nodes={rfNodes}
      edges={rfEdges}
      nodeTypes={nodeTypes}
      onNodesChange={onNodesChange}
      onEdgesChange={onEdgesChange}
      onNodeClick={(_, node) => onSelect(node.id)}
      onPaneClick={() => onSelect("")}
      nodesConnectable={false}
      deleteKeyCode={null}
      fitView
      fitViewOptions={{ padding: 0.08 }}
      minZoom={0.15}
      maxZoom={2}
      onlyRenderVisibleElements
    >
      <FitOnce />
      <Background variant={BackgroundVariant.Dots} gap={16} size={1} color={palette.asset} style={{ opacity: 0.35 }} />
      <Controls showInteractive={false} />
      <MiniMap
        pannable
        zoomable
        nodeStrokeWidth={0}
        nodeBorderRadius={4}
        maskColor="rgba(120, 120, 120, 0.18)"
        nodeColor={(n) => {
          const sn = (n.data as SurfaceNodeData | undefined)?.n;
          if (!sn) return palette.asset;
          if (sn.kind === "goal") return palette.goal;
          if (sn.kind === "intent") return palette.intent;
          if (sn.kind === "finding") return palette.finding;
          if (sn.kind === "proof") return palette.proof;
          return palette.asset;
        }}
      />
      <Panel position="top-left">
        <div className="surface-legend">
          <div className="surface-legend-row">
            {(
              [
                ["plan", "planner decision", palette.plan],
                ["goal", "goal", palette.goal],
                ["intent", "intent", palette.intent],
                ["finding", "finding", palette.finding],
                ["asset", "asset", palette.asset],
                ["proof", "proof", palette.proof],
                ["report", "report", palette.report],
              ] as const
            ).map(([key, label, color]) => (
              <span key={key} className="surface-legend-item">
                <span className="surface-legend-dot" style={{ background: color }} />
                {label}
              </span>
            ))}
          </div>
          <div className="surface-legend-row surface-legend-sep">
            {(Object.keys(EDGE_LABELS) as EdgeKind[]).map((k) => (
              <span key={k} className="surface-legend-item">
                <span className="surface-legend-line" style={{ background: palette[k] }} />
                {EDGE_LABELS[k]}
              </span>
            ))}
          </div>
        </div>
      </Panel>
    </ReactFlow>
  );
}

// ---- screen ---------------------------------------------------------------

export function SurfaceScreen() {
  const [tasks, setTasks] = useState<V2TaskLite[] | null>(null);
  const [taskId, setTaskId] = useState("");
  const [graph, setGraph] = useState<SurfaceGraph | null>(null);
  const [selectedId, setSelectedId] = useState<string>("");
  const [error, setError] = useState("");
  const [unavailable, setUnavailable] = useState(false);
  const [live, setLive] = useState(true);
  const [view, setView] = useState<"chart" | "table">("chart");
  const [reportOpen, setReportOpen] = useState(false);
  const palette = usePalette();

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
    setSelectedId("");
    setGraph(null);
    void load(taskId);
  }, [taskId, load]);

  useEffect(() => {
    if (!live || !taskId) return;
    const running = graph?.task?.status === "running" || graph?.task?.status === "queued" || graph?.task?.status === "draining";
    if (!running) return;
    const t = setInterval(() => void load(taskId), 5000);
    return () => clearInterval(t);
  }, [live, taskId, graph?.task?.status, load]);

  // Escape closes the node detail drawer.
  useEffect(() => {
    if (!selectedId) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setSelectedId("");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selectedId]);

  const nodes = graph?.nodes ?? [];
  const edges = graph?.edges ?? [];
  const byId = useMemo(() => {
    const m = new Map<string, SurfaceNode>();
    nodes.forEach((n) => m.set(n.id, n));
    return m;
  }, [nodes]);
  const selectedNode = selectedId ? byId.get(selectedId) : undefined;

  // Findings with a bound proof: an evidenced_by edge means a captured
  // exchange is bound to that finding (the proof card reads it). Findings
  // without one show "no proof bound" instead of a silently empty column.
  const proven = useMemo(() => {
    const s = new Set<string>();
    for (const e of edges) if (e.kind === "evidenced_by") s.add(e.from);
    return s;
  }, [edges]);

  // related: the selected node plus its direct neighbors (other nodes dim).
  const related = useMemo(() => {
    const s = new Set<string>();
    if (!selectedId) return null;
    s.add(selectedId);
    for (const e of edges) {
      if (e.from === selectedId) s.add(e.to);
      if (e.to === selectedId) s.add(e.from);
    }
    return s;
  }, [selectedId, edges]);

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
    <div className="surface-host">
      <header className="page-head">
        <div>
          <h2>Surface</h2>
        </div>
        <div className="row-actions">
          <button
            className="btn-back"
            disabled={!taskId}
            onClick={() => { setSelectedId(""); setReportOpen(true); }}
          >
            Report
          </button>
          <button className="btn-back" onClick={() => setView(view === "chart" ? "table" : "chart")}>
            {view === "chart" ? "Table view" : "Graph view"}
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
        <div style={{ marginBottom: 10, display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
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
        </div>
      )}

      {error && <p className="chip err" style={{ display: "inline-block", marginBottom: 8 }}>{error}</p>}

      {graph && view === "chart" && (
        <div className="surface-canvas">
          {nodes.length === 0 ? (
            <p className="muted small" style={{ padding: 16 }}>
              {graph.task?.status === "running" || graph.task?.status === "queued"
                ? "Waiting for the planner to record its first goals and intents…"
                : "This task recorded no goals, intents or findings yet."}
            </p>
          ) : (
            <ReactFlowProvider>
              <SurfaceCanvas
                key={taskId}
                nodes={nodes}
                edges={edges}
                selectedId={selectedId}
                onSelect={setSelectedId}
                proven={proven}
                related={related}
                palette={palette}
              />
            </ReactFlowProvider>
          )}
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
                  <tr key={n.id} style={{ cursor: "pointer" }} onClick={() => { setSelectedId(n.id); setView("chart"); }}>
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
        <div className="scrape-drawer-overlay" onClick={() => setSelectedId("")} role="presentation">
          <aside
            className="drawer"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-modal="true"
            aria-label={`${selectedNode.kind}: ${selectedNode.label}`}
          >
            <div className="drawer-head">
              <div className="meta">
                <b className="small" style={{ minWidth: 0, overflowWrap: "anywhere" }}>{selectedNode.label}</b>
                {selectedNode.kind === "finding" && <span className={sevClass(selectedNode.severity)}>{selectedNode.severity}</span>}
                {selectedNode.verdict && <span className="chip">{selectedNode.verdict}</span>}
                {selectedNode.state && <span className="chip muted">{STATE_LABELS[selectedNode.state] ?? selectedNode.state}</span>}
                {selectedNode.owner && <span className="chip info mono">{selectedNode.owner}</span>}
                {selectedNode.kind === "decision" && selectedNode.action && <span className="chip">{selectedNode.action}</span>}
                {selectedNode.kind === "proof" && selectedNode.verify_status && (
                  <span className={`chip ${selectedNode.verify_status === "verified" ? "ok" : "muted"}`}>{selectedNode.verify_status}</span>
                )}
                <span className="chip muted">{selectedNode.kind}</span>
                <button className="btn-back small" style={{ marginLeft: "auto" }} onClick={() => setSelectedId("")}>close</button>
              </div>
              {(selectedNode.started_at || selectedNode.finished_at || selectedNode.created_at) && (
                <p className="muted small" style={{ margin: "8px 0 0" }}>
                  {selectedNode.created_at && <>created {new Date(selectedNode.created_at).toLocaleString()} </>}
                  {selectedNode.started_at && <>{" · "}started {new Date(selectedNode.started_at).toLocaleString()} </>}
                  {selectedNode.finished_at && <>{" · "}finished {new Date(selectedNode.finished_at).toLocaleString()}</>}
                </p>
              )}
            </div>
            <div className="drawer-body">
              {selectedNode.detail && (
                <p className="small" style={{ whiteSpace: "pre-wrap" }}>
                  {selectedNode.kind === "intent" && <b>Planner approach: </b>}
                  {selectedNode.detail}
                </p>
              )}

              {selectedNode.kind === "finding" && (
                <>
                  <h3 style={{ margin: "14px 0 4px" }}>Fix recommendation</h3>
                  <div style={{ display: "flex", gap: 6, alignItems: "center", marginBottom: 6, flexWrap: "wrap" }}>
                    <span className={sourceClass(selectedNode.remediation_source)}>
                      {SOURCE_LABELS[selectedNode.remediation_source ?? ""] ?? selectedNode.remediation_source}
                    </span>
                    {selectedNode.module && <span className="muted small mono">{selectedNode.module}</span>}
                    {selectedNode.refs?.url && <span className="muted small mono wrap-anywhere">{selectedNode.refs.url}</span>}
                    <button className="btn-back small" onClick={() => void navigator.clipboard?.writeText(selectedNode.remediation ?? "")}>
                      copy
                    </button>
                  </div>
                  <p className="small" style={{ whiteSpace: "pre-wrap" }}>{selectedNode.remediation}</p>
                </>
              )}

              {selectedNode.kind === "decision" && (
                <>
                  <h3 style={{ margin: "14px 0 4px" }}>Planner decision</h3>
                  <p className="muted small">
                    The planner's recorded decision, verbatim from the plan trace
                    {selectedNode.created_at && <> at {new Date(selectedNode.created_at).toLocaleString()}</>}.
                  </p>
                  {(selectedNode.objectives ?? []).length > 0 && (
                    <>
                      <p className="small" style={{ margin: "10px 0 4px" }}>
                        <b>Objectives queued ({selectedNode.objectives!.length})</b>
                      </p>
                      <ol className="small" style={{ margin: 0, paddingLeft: 20, display: "grid", gap: 4 }}>
                        {selectedNode.objectives!.map((o, i) => (
                          <li key={i} style={{ overflowWrap: "anywhere" }}>{o}</li>
                        ))}
                      </ol>
                    </>
                  )}
                  {selectedNode.reason && (
                    <p className="small" style={{ margin: "10px 0 0", whiteSpace: "pre-wrap" }}>
                      <b>Reason:</b> {selectedNode.reason}
                    </p>
                  )}
                  {selectedNode.hint && (
                    <p className="small muted" style={{ margin: "6px 0 0", whiteSpace: "pre-wrap" }}>
                      <b>Hint:</b> {selectedNode.hint}
                    </p>
                  )}
                </>
              )}

              {selectedNode.kind === "report" && (
                <>
                  <h3 style={{ margin: "14px 0 4px" }}>Report</h3>
                  <p className="muted small">
                    {selectedNode.state === "written"
                      ? "The campaign's narrative is written: one advisory model pass over the merged case file (v1 findings, chat drafts, v2 evidence), labelled AI-GENERATED in every download. It never changes a verdict."
                      : "The narrative writes itself when the campaign completes - one advisory model pass over the merged case file. If it stays pending, no model is configured or the report feature is off; Generate works by hand."}
                  </p>
                  <button className="btn-primary small" style={{ marginTop: 8 }} onClick={() => setReportOpen(true)}>
                    Open the report
                  </button>
                </>
              )}

              {selectedNode.kind === "proof" && selectedNode.refs?.traffic_id && (
                <>
                  <h3 style={{ margin: "14px 0 4px" }}>Bound proof</h3>
                  <p className="muted small">
                    Traffic exchange <span className="mono">{selectedNode.refs.traffic_id}</span> bound to finding{" "}
                    <span className="mono">{selectedNode.refs.finding_id?.slice(0, 8)}</span> - open it on the Traffic screen.
                  </p>
                  {selectedNode.quote && (
                    <blockquote
                      className="small mono"
                      style={{
                        margin: "8px 0 0",
                        padding: "8px 10px",
                        borderRadius: "var(--radius-sm)",
                        border: "1px solid var(--glass-border)",
                        background: "var(--glass-soft)",
                        whiteSpace: "pre-wrap",
                        overflowWrap: "anywhere",
                      }}
                    >
                      {selectedNode.quote}
                    </blockquote>
                  )}
                </>
              )}

              {chain.length > 0 && (
                <>
                  <h3 style={{ margin: "14px 0 4px" }}>Provenance</h3>
                  <div className="pchips">
                    {chain.map((c) => (
                      <button key={c.id} type="button" className="pchip" onClick={() => setSelectedId(c.id)}>
                        {c.kind}: {oneLine(c.label).slice(0, 60)}
                      </button>
                    ))}
                  </div>
                </>
              )}
            </div>
          </aside>
        </div>
      )}
    </div>
  );
}

function sevClass(sev?: string) {
  switch (sev) {
    case "critical":
      return "chip err";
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
