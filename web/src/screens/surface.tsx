import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useErrorToast } from "../components/toast";
import { useKept } from "../hooks/useKept";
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
import { Icon } from "../components/nav/icons";
import type { IconName } from "../navigation/sidebar";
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

// ---- layered layout (lineage tidy-tree placement) -------
// The whiteboard reads left-to-right by DEPENDENCY DEPTH, not by arrival
// time: each node's column is its longest-path distance from the origin
// (cycle-safe DFS breaks back-edges), so a finding sits right of the intent
// that yielded it, and a planner decision informed by those findings sits
// right of them - the next wave opens rightward naturally. Within a column,
// barycenter sweeps order nodes to minimize edge crossings, and every column
// is centered on the shared midline, so the graph reads as a lens/wave that
// grows and narrows instead of one vertical stack.

const CARD_W: Record<string, number> = {
  decision: 230, goal: 264, intent: 264, finding: 264, proof: 190, report: 200,
  asset: 240, // default for every asset kind
};
const COL_W = 300; // fixed column advance (depth-driven x: never shifts other columns)
const ROW_H = 122; // vertical slot: compact card + air
const CARD_H = 96; // compact card: head + title + 2-line body
const PAD_Y = 16;
// The readable-zoom floor for the initial view: a big campaign cannot fit a
// screen at readable zoom, so the first view frames the ACTIVE wave (the
// right-most columns) instead of zooming out to a cramped overview.
const ZOOM_FLOOR = 0.6;

type Placement = { x: number; y: number; w: number };

function cardWidth(n: SurfaceNode): number {
  return CARD_W[n.kind] ?? CARD_W.asset;
}

function computeLayout(nodes: SurfaceNode[], edges: SurfaceEdge[]): Map<string, Placement> {
  // Tidy-tree layout (rotated sideways): the board is organized by LINEAGE -
  // who started what. Each planner decision owns a contiguous vertical band
  // holding everything it created: its goal, the intents it dispatched, the
  // findings those intents reported, the proofs and assets behind them. The
  // decision spine flows left to right through the bands; children sit one
  // column right of their parent; siblings stack in creation order.
  //
  // Structural parents (first match wins, parent must not be younger than
  // the child - creation order makes the structure acyclic):
  //   decision -> previous decision (the spine; first one under the root)
  //   goal     -> the add_goal decision that created it
  //   intent   -> the add_intent decision that dispatched it, else its goal
  //   finding  -> the intent that reported it
  //   proof    -> its finding
  //   asset    -> the first finding that landed on it
  // Feedback lines (informed) and duplicate provenance stay drawn but never
  // influence positions.
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const chron = [...nodes].sort((a, b) => {
    const d = Date.parse(a.created_at ?? "") - Date.parse(b.created_at ?? "");
    return d !== 0 ? d : (a.id < b.id ? -1 : 1);
  });
  const rank = new Map(chron.map((n, i) => [n.id, i]));
  const idset = new Set(nodes.map((n) => n.id));
  const incoming = new Map<string, string[]>();
  for (const e of edges) {
    if (!idset.has(e.from) || !idset.has(e.to) || e.from === e.to) continue;
    const a = incoming.get(e.to);
    if (a) a.push(e.from);
    else incoming.set(e.to, [e.from]);
  }

  const parent = new Map<string, string>();
  const hasParent = new Set<string>();
  const setParent = (child: string, cand?: string) => {
    if (!cand || hasParent.has(child) || cand === child) return;
    const pi = rank.get(cand) ?? Infinity;
    const ci = rank.get(child) ?? 0;
    if (pi > ci) return; // a parent cannot be younger than its child
    parent.set(child, cand);
    hasParent.add(child);
  };
  const earliestOf = (cands: string[], filter?: (id: string) => boolean) =>
    cands
      .filter((p) => idset.has(p) && (!filter || filter(p)))
      .sort((a, b) => (rank.get(a) ?? 0) - (rank.get(b) ?? 0))[0];
  const isPlan = (id: string) => id.startsWith("plan:");
  const isGoal = (id: string) => byId.get(id)?.kind === "goal";
  const isIntent = (id: string) => byId.get(id)?.kind === "intent";
  const isFinding = (id: string) => byId.get(id)?.kind === "finding";

  const root = chron.find((n) => n.kind === "goal" && n.created_by === "engine")?.id;
  let prevDecision: string | undefined;
  for (const n of chron) {
    if (n.kind !== "decision") continue;
    setParent(n.id, prevDecision ?? root);
    prevDecision = n.id;
  }
  for (const n of chron) {
    if (n.kind !== "goal" || hasParent.has(n.id)) continue;
    setParent(n.id, earliestOf(incoming.get(n.id) ?? [], isPlan));
  }
  for (const n of chron) {
    if (n.kind !== "intent" || hasParent.has(n.id)) continue;
    const inc = incoming.get(n.id) ?? [];
    setParent(n.id, earliestOf(inc, isPlan));
    if (!hasParent.has(n.id)) setParent(n.id, earliestOf(inc, isGoal));
  }
  for (const n of chron) {
    if (n.kind !== "finding" || hasParent.has(n.id)) continue;
    const viaRef = n.refs?.intent_id && idset.has(n.refs.intent_id) ? n.refs.intent_id : undefined;
    setParent(n.id, viaRef ?? earliestOf(incoming.get(n.id) ?? [], isIntent));
  }
  for (const n of chron) {
    const inc = incoming.get(n.id) ?? [];
    if (n.kind === "proof" && !hasParent.has(n.id)) setParent(n.id, earliestOf(inc, isFinding));
    if (n.kind === "asset" && !hasParent.has(n.id)) setParent(n.id, earliestOf(inc, isFinding));
  }

  // Children lists in creation order; roots = nodes without a parent.
  const children = new Map<string, string[]>();
  for (const n of chron) {
    const p = parent.get(n.id);
    if (!p || p === n.id) continue;
    const a = children.get(p);
    if (a) a.push(n.id);
    else children.set(p, [n.id]);
  }

  // Tidy assignment: depth-first over the forest. A leaf takes the next
  // free row; a parent takes its FIRST child's row (top-aligned over its
  // band) - subtrees stay contiguous and the wave cascades diagonally.
  const rowOf = new Map<string, number>();
  const depthOf = new Map<string, number>();
  let cursor = 0;
  const walk = (id: string, depth: number): number => {
    if (rowOf.has(id)) return rowOf.get(id) as number; // defensive: cycle guard
    depthOf.set(id, depth);
    const kids = children.get(id) ?? [];
    if (kids.length === 0) {
      const r = cursor++;
      rowOf.set(id, r);
      return r;
    }
    let first = -1;
    for (const k of kids) {
      const r = walk(k, depth + 1);
      if (first < 0) first = r;
    }
    rowOf.set(id, first);
    return first;
  };
  for (const n of chron) {
    if (!hasParent.has(n.id)) walk(n.id, 0);
  }
  for (const n of chron) {
    if (rowOf.has(n.id)) continue;
    // Unreached (defensive): park after everything at its parent's depth+1.
    const r = cursor++;
    rowOf.set(n.id, r);
    depthOf.set(n.id, (depthOf.get(parent.get(n.id) ?? "") ?? -1) + 1);
  }

  // Positions: column = lineage depth (fixed advance), row = tidy assignment.
  const pos = new Map<string, Placement>();
  for (const n of nodes) {
    pos.set(n.id, {
      x: (depthOf.get(n.id) ?? 0) * COL_W,
      y: PAD_Y + (rowOf.get(n.id) ?? 0) * ROW_H,
      w: cardWidth(n),
    });
  }
  return pos;
}
// ---- React Flow node card -------------------------------------------------

type SurfaceNodeData = {
  n: SurfaceNode;
  dim: boolean;
  hasProof: boolean;
  collapsed?: WaveSummary;
};

type SurfaceRFNode = RFNode<SurfaceNodeData, "surface">;

// Card identity per kind: ZERQON's own icon vocabulary (the console's one
// authored icon set), one glyph per lane.
const KIND_META: Record<string, { label: string; icon: IconName }> = {
  decision: { label: "planner", icon: "brain" },
  goal: { label: "goal", icon: "shield" },
  intent: { label: "intent", icon: "agents" },
  finding: { label: "finding", icon: "findings" },
  asset: { label: "asset", icon: "assets" },
  proof: { label: "proof", icon: "traffic" },
  report: { label: "report", icon: "export" },
};

function SurfaceCard({ data, selected }: NodeProps<SurfaceRFNode>) {
  const { n, dim, hasProof, collapsed } = data;
  const meta = KIND_META[n.kind] ?? KIND_META.asset;
  const isFinding = n.kind === "finding";
  const isLive = n.kind === "intent" && n.state === "claimed";
  // layered card anatomy: icon-tile header with the kind label, a bold
  // one-line title, a clamped body (the model's words are the story - they
  // get three lines, not one), and a mono node id in the corner. The kind
  // wash, severity/proof chips and fix lines stay ZERQON.
  return (
    <div style={{ position: "relative", width: "100%", height: "100%" }}>
      <div
        className={`surface-card kind-${KIND_CLASS[n.kind] ?? "asset"}${selected ? " selected" : ""}${dim ? " dim" : ""}${isLive ? " live" : ""}`}
        aria-label={`${n.kind}: ${n.label}`}
      >
        <div className="surface-card-head">
          <span className={`surface-ico ico-${KIND_CLASS[n.kind] ?? "asset"}`} aria-hidden="true">
            <Icon name={meta.icon} size={11} />
          </span>
          <span className="surface-kind">{meta.label}</span>
          {isFinding && n.severity && <span className={sevClass(n.severity)}>{n.severity}</span>}
          {n.kind === "intent" && n.state && <span className="chip muted">{STATE_LABELS[n.state] ?? n.state}</span>}
          {n.kind === "intent" && n.owner && <span className="chip info mono">{n.owner}</span>}
          {n.kind === "decision" && <span className="chip decision">{n.action ?? "decide"}</span>}
          {collapsed && (
            <span className="chip ok">
              {collapsed.findings} {collapsed.findings === 1 ? "finding" : "findings"}
              {collapsed.proofs > 0 && ` · ${collapsed.proofs} ${collapsed.proofs === 1 ? "proof" : "proofs"}`}
            </span>
          )}
          {n.kind === "goal" && <span className="chip muted">{n.created_by === "engine" ? "start" : "goal"}</span>}
          {n.kind === "proof" && <span className="chip ok">proof</span>}
          {n.kind === "report" && <span className={`chip ${n.state === "written" ? "ok" : "muted"}`}>{n.state === "written" ? "written" : "pending"}</span>}
          {(n.objectives?.length ?? 0) > 0 && (
            <span className="chip muted">{n.objectives!.length} {n.objectives!.length === 1 ? "intent" : "intents"}</span>
          )}
          <span style={{ flex: 1 }} />
          {isLive && <span className="surface-live-dot" aria-hidden="true" />}
          <span className="surface-nid mono">#{n.id.replace(/^[a-z]+:/, "").slice(0, 8)}</span>
        </div>
        <b className="surface-title" style={{ lineHeight: 1.25 }}>{oneLine(n.label)}</b>
        {isFinding ? (
          <div className="surface-body muted small">
            <span className={sourceClass(n.remediation_source)}>{SOURCE_LABELS[n.remediation_source ?? ""] ?? n.remediation_source}</span>{" "}
            {oneLine(n.remediation ?? "")}
            {hasProof === false && <span className="chip muted" style={{ marginLeft: 6 }}>no proof bound</span>}
          </div>
        ) : n.kind === "asset" ? (
          <div className="surface-body muted small mono">{n.kind}</div>
        ) : n.kind === "proof" && n.refs?.traffic_id ? (
          <div className="surface-body muted small mono">traffic {n.refs.traffic_id.slice(0, 8)}</div>
        ) : n.kind === "decision" && (n.objectives?.length ?? 0) > 0 ? (
          <div className="surface-body muted small">{oneLine(n.objectives![0])}</div>
        ) : n.kind === "report" ? (
          <div className="surface-body muted small">{n.state === "written" ? "auto-written on completion" : "written when the campaign completes"}</div>
        ) : n.detail ? (
          <div className="surface-body muted small">{oneLine(n.detail)}</div>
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

// FitOnce frames the canvas when React Flow has measured the nodes. A big
// campaign cannot fit a screen at readable zoom (a batch column stacks 10+
// cards and fit-view lands at ~0.4 - a cramped wall of tiny cards), so when
// the full fit drops below ZOOM_FLOOR the first view frames the ACTIVE wave
// (the two right-most columns) instead; the operator pans left for history
// and the minimap covers the rest.
function FitOnce() {
  const { fitView, getZoom, getNodes } = useReactFlow();
  const initialized = useNodesInitialized();
  const done = useRef(false);
  useEffect(() => {
    if (!initialized || done.current) return;
    done.current = true;
    const raf = requestAnimationFrame(() => {
      void fitView({ padding: 0.08, duration: 300 }).then(() => {
        if (getZoom() >= ZOOM_FLOOR) return;
        const ns = getNodes();
        if (ns.length === 0) return;
        const maxX = Math.max(...ns.map((n) => n.position.x));
        const wave = ns
          .filter((n) => n.position.x >= maxX - 2 * COL_W)
          .map((n) => ({ id: n.id }));
        if (wave.length === 0) return;
        void fitView({ padding: 0.12, nodes: wave, duration: 300 });
      });
    });
    return () => cancelAnimationFrame(raf);
  }, [initialized, fitView, getZoom, getNodes]);
  return null;
}

// ---- finished-wave collapse ------------------------------------------------

// A finished intent (done/failed) whose report is fully recorded - findings
// and proofs all terminal - collapses into ONE summary card: the intent card
// carrying "N findings · M proofs" chips. Running intents stay expanded, and
// asset cards stay out (they are provenance hubs shared across findings).
// The toggle in the header expands everything again.
type WaveSummary = { findings: number; proofs: number };

function buildCollapsedGraph(
  g: SurfaceGraph,
): { nodes: SurfaceNode[]; edges: SurfaceEdge[]; summaries: Map<string, WaveSummary> } {
  const nodes = g.nodes ?? [];
  const edges = g.edges ?? [];
  const summaries = new Map<string, WaveSummary>();
  const terminal = (s?: string) => s === "done" || s === "failed" || s === "dead";

  // Structural children: yields (intent -> finding), evidenced_by (finding -> proof).
  const kids = new Map<string, string[]>();
  for (const e of edges) {
    if (e.kind !== "yields" && e.kind !== "evidenced_by") continue;
    if (!idSetOf(nodes).has(e.from) || !idSetOf(nodes).has(e.to)) continue;
    const a = kids.get(e.from);
    if (a) a.push(e.to);
    else kids.set(e.from, [e.to]);
  }

  // Collapse roots: terminal intents with at least one recorded finding.
  const memberOf = new Map<string, string>(); // member id -> intent id
  for (const n of nodes) {
    if (n.kind !== "intent" || !terminal(n.state)) continue;
    const members: string[] = [];
    const stack = [n.id];
    while (stack.length) {
      const id = stack.pop() as string;
      for (const k of kids.get(id) ?? []) {
        const kn = byIdOf(nodes, k);
        if (!kn) continue;
        if (kn.kind === "finding" || kn.kind === "proof") {
          if (!memberOf.has(k)) {
            memberOf.set(k, n.id);
            members.push(k);
            stack.push(k);
          }
        }
      }
    }
    if (members.length === 0) continue;
    const findings = members.filter((m) => byIdOf(nodes, m)?.kind === "finding").length;
    const proofs = members.filter((m) => byIdOf(nodes, m)?.kind === "proof").length;
    summaries.set(n.id, { findings, proofs });
    for (const m of members) memberOf.set(m, n.id);
  }
  if (summaries.size === 0) return { nodes, edges, summaries };

  // Rewrite: member endpoints re-point at their summary intent; internal
  // member-to-member edges drop; duplicates dedupe.
  const kept = new Set(nodes.filter((n) => !memberOf.has(n.id)).map((n) => n.id));
  const newNodes = nodes.filter((n) => !memberOf.has(n.id));
  const seen = new Set<string>();
  const newEdges: SurfaceEdge[] = [];
  for (const e of edges) {
    const from = memberOf.get(e.from) ?? e.from;
    const to = memberOf.get(e.to) ?? e.to;
    if (from === to) continue; // internal to the collapsed wave
    if (!kept.has(from) || !kept.has(to)) continue;
    const dk = `${e.kind}|${from}|${to}`;
    if (seen.has(dk)) continue;
    seen.add(dk);
    newEdges.push({ ...e, from, to });
  }
  return { nodes: newNodes, edges: newEdges, summaries };
}

let idSetCache: { src: SurfaceNode[]; set: Set<string> } | null = null;
function idSetOf(nodes: SurfaceNode[]): Set<string> {
  if (!idSetCache || idSetCache.src !== nodes) idSetCache = { src: nodes, set: new Set(nodes.map((n) => n.id)) };
  return idSetCache.set;
}
function byIdOf(nodes: SurfaceNode[], id: string): SurfaceNode | undefined {
  return idSetOf(nodes).has(id) ? nodes.find((n) => n.id === id) : undefined;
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
  summaries: Map<string, WaveSummary>;
};

// SurfaceCanvas owns the React Flow node/edge state. Only positions the
// operator actually dragged are preserved across polls; every other node
// snaps to the current layout - a sticky old position would collide with
// fresh ones as columns shift while the campaign grows (overlapping cards).
function SurfaceCanvas({ nodes, edges, selectedId, onSelect, proven, related, palette, summaries }: CanvasProps) {
  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<SurfaceRFNode>([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<RFEdge>([]);
  const draggedIds = useRef(new Set<string>());

  const layout = useMemo(() => computeLayout(nodes, edges), [nodes, edges]);

  useEffect(() => {
    setRfNodes((prev) => {
      const prevPos = new Map(prev.map((p) => [p.id, p.position]));
      return nodes.map((n) => {
        const slot = layout.get(n.id);
        const position = draggedIds.current.has(n.id)
          ? (prevPos.get(n.id) ?? { x: slot?.x ?? 0, y: slot?.y ?? 0 })
          : { x: slot?.x ?? 0, y: slot?.y ?? 0 };
        const sum = summaries.get(n.id);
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
            hasProof: proven.has(n.id) || !!sum,
            collapsed: sum,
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
        // the live-path rule: only edges INTO a running intent animate,
        // so the canvas shows exactly where the campaign is working instead
        // of every line pulsing at once.
        const target = nodes.find((n) => n.id === e.to);
        const live = target?.kind === "intent" && target.state === "claimed";
        return {
          id: `e:${e.kind}:${e.from}->${e.to}:${i}`,
          source: e.from,
          target: e.to,
          sourceHandle,
          targetHandle,
          type: "default",
          animated: live,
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
      onNodeDragStop={(_, node) => draggedIds.current.add(node.id)}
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
  const [taskId, setTaskId] = useKept("surface.taskId", "");
  const [graph, setGraph] = useState<SurfaceGraph | null>(null);
  const [selectedId, setSelectedId] = useState<string>("");
  const [error, setError] = useState("");
  useErrorToast(error);
  const [unavailable, setUnavailable] = useState(false);
  const [live, setLive] = useState(true);
  const [view, setView] = useState<"chart" | "table">("chart");
  const [reportOpen, setReportOpen] = useState(false);
  const [compact, setCompact] = useState(true);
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

  // the poll guard: a signature of the render-affecting fields; an
  // unchanged poll skips the state update entirely, so the canvas never
  // rebuilds (and the operator's pan/zoom/selection never jitter) while the
  // campaign idles between steps.
  const graphSig = useRef("");
  const load = useCallback(async (id: string) => {
    if (!id) return;
    try {
      const g = await api.taskSurface(id);
      const sig = JSON.stringify([
        g.task?.status,
        g.counts,
        (g.nodes ?? []).map((n) => [n.id, n.kind, n.state, n.label, n.detail, n.severity, n.verdict]),
        (g.edges ?? []).map((e) => [e.from, e.to, e.kind]),
      ]);
      if (sig === graphSig.current) return;
      graphSig.current = sig;
      setGraph(g);
      setError("");
    } catch (e) {
      if (String(e).includes("503")) setUnavailable(true);
      else setError(String(e).replace(/^\d+: /, ""));
    }
  }, []);

  useEffect(() => {
    graphSig.current = ""; // task switch: force the next refresh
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

  // Finished-wave collapse: terminal intents fold into summary cards
  // carrying their finding/proof counts. Running work stays expanded.
  const shown = useMemo(() => {
    if (!graph) return null;
    if (!compact) return { nodes: graph.nodes, edges: graph.edges, summaries: new Map<string, WaveSummary>() };
    return buildCollapsedGraph(graph);
  }, [graph, compact]);

  const nodes = shown?.nodes ?? [];
  const edges = shown?.edges ?? [];
  const summaries = shown?.summaries ?? new Map<string, WaveSummary>();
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
          {view === "chart" && (
            <button
              className={`btn-back${compact ? " active" : ""}`}
              title="Finished intents fold into summary cards carrying their finding and proof counts"
              onClick={() => setCompact((v) => !v)}
            >
              {compact ? "Compact: on" : "Compact: off"}
            </button>
          )}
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
                summaries={summaries}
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
