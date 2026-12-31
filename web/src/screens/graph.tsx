import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Help } from "../components/frame";
import { useErrorToast } from "../components/toast";
import { useKept } from "../hooks/useKept";
import { api, type CorpusReport, type CoverageRow, type GraphAsset, type GraphGoal, type GraphNode, type GraphTrace, type V2TaskLite } from "../api";

// Graph views (gap-closure G3): the v2 engine's exploration graph and the
// per-task coverage ledger on one dependency-free canvas. Layout is a
// deterministic hierarchical tree (children stacked or wrapped into leaf
// columns) with orthogonal, arrowheaded connectors, so every node has a
// visible line to its parent, large fan-outs fit the panel, and unchanged
// 2.5s polls never move anything.

type ViewMode = "exploration" | "coverage";

type SimNode = {
  id: string;
  title: string;
  kind: string; // node kind (exploration) or coverage state (coverage view)
  pinned?: boolean;
  createdBy?: string;
};

type EdgeSpec = { src: string; dst: string; kind: string };
type PlacedNode = SimNode & { x: number; y: number; labelMax: number };
type RoutedEdge = { kind: string; srcIdx: number; dstIdx: number; points: Array<[number, number]> };
type GraphLayout = { nodes: PlacedNode[]; edges: RoutedEdge[]; height: number };

const KIND_COLORS: Record<string, { css: string; fallback: string }> = {
  goal: { css: "var(--g-goal)", fallback: "#6cb6ff" },
  intent: { css: "var(--g-intent)", fallback: "#e5a455" },
  fact: { css: "var(--g-fact)", fallback: "#4ead83" },
  finding: { css: "var(--g-finding)", fallback: "#e47474" },
  hint: { css: "var(--g-hint)", fallback: "#c39be0" },
  tested: { css: "var(--g-tested)", fallback: "#4ead83" },
  untested: { css: "var(--g-untested)", fallback: "#e5a455" },
  out_of_scope: { css: "var(--g-out)", fallback: "#9aa3ad" },
};

const EDGE_COLORS: Record<string, { css: string; fallback: string }> = {
  spawns: { css: "var(--edge-spawns)", fallback: "#8b949e" },
  yields: { css: "var(--edge-yields)", fallback: "#d29922" },
  derived_from: { css: "var(--edge-found-on)", fallback: "#4c9aff" },
  depends_on: { css: "var(--edge-found-on)", fallback: "#4c9aff" },
  proves: { css: "var(--edge-evidenced-by)", fallback: "#3fb950" },
  parent: { css: "var(--edge-spawns)", fallback: "#8b949e" },
};

const EDGE_LABELS: Record<string, string> = {
  spawns: "spawns",
  yields: "yields",
  derived_from: "derived from",
  depends_on: "depends on",
  proves: "proves",
  parent: "parent asset",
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

const EXPLORATION_ORDER = ["goal", "intent", "finding", "hint", "fact"];
const COVERAGE_ORDER = ["tested", "untested", "out_of_scope"];
const CELL_W = 152;
const ROW_H = 34;
const PAD_X = 72;
const PAD_Y = 26;
const BLOCK_GAP = 12;
const ROOT_GAP = 24;

function colorFor(kind: string): string {
  return KIND_COLORS[kind]?.css ?? "var(--g-out)";
}

// Canvas 2D does not resolve CSS var() strings. Read the computed custom
// property from the live theme so every node kind/state gets its own color.
function resolvedColor(canvas: HTMLCanvasElement, kind: string): string {
  const spec = KIND_COLORS[kind];
  if (!spec) return getComputedStyle(canvas).getPropertyValue("--muted").trim() || "#888";
  const token = spec.css.replace(/^var\(|\)$/g, "");
  return getComputedStyle(canvas).getPropertyValue(token).trim() || spec.fallback;
}

function resolvedEdgeColor(canvas: HTMLCanvasElement, kind: string): string {
  const spec = EDGE_COLORS[kind] ?? EDGE_COLORS.parent;
  const token = spec.css.replace(/^var\(|\)$/g, "");
  return getComputedStyle(canvas).getPropertyValue(token).trim() || spec.fallback;
}

function edgeColorFor(kind: string): string {
  return (EDGE_COLORS[kind] ?? EDGE_COLORS.parent).css;
}

// strokeRoutedEdge draws an orthogonal edge polyline plus a filled arrowhead
// whose tip sits on the destination circle's rim.
function strokeRoutedEdge(
  ctx: CanvasRenderingContext2D,
  points: Array<[number, number]>,
  color: string,
  lineWidth: number,
  alpha: number,
  dstRadius: number,
) {
  if (points.length < 2) return;
  ctx.save();
  ctx.globalAlpha = alpha;
  ctx.strokeStyle = color;
  ctx.lineWidth = lineWidth;
  ctx.lineJoin = "round";
  ctx.lineCap = "round";
  ctx.beginPath();
  ctx.moveTo(points[0][0], points[0][1]);
  for (let i = 1; i < points.length; i++) ctx.lineTo(points[i][0], points[i][1]);
  ctx.stroke();
  const [px, py] = points[points.length - 2];
  const [cx, cy] = points[points.length - 1];
  let dx = cx - px;
  let dy = cy - py;
  const len = Math.hypot(dx, dy) || 1;
  dx /= len;
  dy /= len;
  const tipX = cx - dx * (dstRadius + 2);
  const tipY = cy - dy * (dstRadius + 2);
  const baseX = tipX - dx * 7;
  const baseY = tipY - dy * 7;
  const nx = -dy;
  const ny = dx;
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.moveTo(tipX, tipY);
  ctx.lineTo(baseX + nx * 3.4, baseY + ny * 3.4);
  ctx.lineTo(baseX - nx * 3.4, baseY - ny * 3.4);
  ctx.closePath();
  ctx.fill();
  ctx.restore();
}

function fitLabel(ctx: CanvasRenderingContext2D, text: string, maxWidth: number): string {
  if (maxWidth <= 0 || ctx.measureText(text).width <= maxWidth) return text;
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (ctx.measureText(text.slice(0, mid) + "…").width <= maxWidth) lo = mid;
    else hi = mid - 1;
  }
  return text.slice(0, Math.max(1, lo)).trimEnd() + "…";
}

// layoutGraph builds a left-to-right tree:
// - each node sits in a column by depth (PAD_X + depth * CELL_W);
// - non-leaf children stack vertically in the next column;
// - leaf children (the common wide fan-out: facts, endpoints) wrap into as
//   many gutter-fed columns as fit the canvas width, filled column-major;
// - connectors are orthogonal: elbows for non-leaf children, a shared rail
//   plus per-column spines with a stub for every leaf, each ending in an
//   arrowhead. Nothing can be clipped horizontally or overlap its labels.
function layoutGraph(items: SimNode[], links: EdgeSpec[], width: number): GraphLayout {
  const w = Math.max(300, width);
  if (items.length === 0) return { nodes: [], edges: [], height: 240 };

  const index = new Map(items.map((n, i) => [n.id, i]));
  const outgoing: Array<Array<{ to: number; kind: string }>> = items.map(() => []);
  const incoming = items.map(() => 0);
  const validLinks: Array<{ a: number; b: number; kind: string }> = [];
  const seenLink = new Set<string>();
  for (const l of links) {
    const a = index.get(l.src);
    const b = index.get(l.dst);
    if (a === undefined || b === undefined || a === b) continue;
    const key = `${a}>${b}:${l.kind}`;
    if (seenLink.has(key)) continue;
    seenLink.add(key);
    outgoing[a].push({ to: b, kind: l.kind });
    incoming[b]++;
    validLinks.push({ a, b, kind: l.kind });
  }

  // Spanning forest: nodes without an incoming edge are roots; any residual
  // cycle starts a root at the first unvisited node. Extra edges are drawn
  // afterwards as direct links, not part of the layout tree.
  const children: Array<Array<{ to: number; kind: string }>> = items.map(() => []);
  const visited = new Set<number>();
  const walk = (start: number) => {
    if (visited.has(start)) return;
    const queue: number[] = [start];
    visited.add(start);
    for (let qi = 0; qi < queue.length; qi++) {
      const cur = queue[qi];
      for (const e of outgoing[cur]) {
        if (visited.has(e.to)) continue;
        visited.add(e.to);
        children[cur].push(e);
        queue.push(e.to);
      }
    }
  };
  const roots: number[] = [];
  items.forEach((_, i) => {
    if (incoming[i] === 0) {
      roots.push(i);
      walk(i);
    }
  });
  items.forEach((_, i) => {
    if (!visited.has(i)) {
      roots.push(i);
      walk(i);
    }
  });
  children.forEach((list) => list.sort((a, b) => a.to - b.to));

  const placed: Array<PlacedNode | null> = items.map(() => null);
  const routed: RoutedEdge[] = [];
  const usedTree = new Set<string>();

  const layoutNode = (idx: number, depth: number, top: number): { height: number; y: number } => {
    const item = items[idx];
    const x = PAD_X + depth * CELL_W;
    const kids = children[idx];
    const nonLeaf = kids.filter((k) => children[k.to].length > 0);
    const leaves = kids.filter((k) => children[k.to].length === 0);
    let cursor = top;

    const placedNonLeaf: Array<{ to: number; kind: string; y: number }> = [];
    for (const c of nonLeaf) {
      const r = layoutNode(c.to, depth + 1, cursor);
      placedNonLeaf.push({ to: c.to, kind: c.kind, y: r.y });
      usedTree.add(`${idx}>${c.to}`);
      cursor += r.height + BLOCK_GAP;
    }

    const leafCells: Array<{ to: number; kind: string; x: number; y: number }> = [];
    let leafGridTop = cursor;
    if (leaves.length > 0) {
      const firstX = x + CELL_W;
      const maxCenter = Math.max(firstX, w - PAD_X);
      const cols = Math.max(1, Math.min(6, Math.floor((maxCenter - firstX) / CELL_W) + 1));
      const rows = Math.ceil(leaves.length / cols);
      leafGridTop = cursor + 12;
      leaves.forEach((c, i) => {
        // Column-major fill: every column is one contiguous vertical spine.
        const col = Math.floor(i / rows);
        const row = i % rows;
        const cx = firstX + col * CELL_W;
        const cy = leafGridTop + row * ROW_H + ROW_H / 2;
        placed[c.to] = { ...items[c.to], x: cx, y: cy, labelMax: CELL_W - 32 };
        leafCells.push({ to: c.to, kind: c.kind, x: cx, y: cy });
        usedTree.add(`${idx}>${c.to}`);
      });
      cursor = leafGridTop + rows * ROW_H;
    } else if (nonLeaf.length === 0) {
      cursor = top + ROW_H;
    } else {
      cursor -= BLOCK_GAP; // drop the trailing gap after the last non-leaf child
    }

    const height = Math.max(ROW_H, cursor - top);
    const py = top + height / 2;
    placed[idx] = { ...item, x, y: py, labelMax: CELL_W - 32 };

    // Non-leaf child: elbow through the column gutter.
    const midX = x + CELL_W / 2;
    for (const c of placedNonLeaf) {
      routed.push({
        kind: c.kind,
        srcIdx: idx,
        dstIdx: c.to,
        points: [[x, py], [midX, py], [midX, c.y], [x + CELL_W, c.y]],
      });
    }
    // Leaf fan: parent -> riser -> rail above the grid -> per-column spine
    // -> short stub into every leaf, so all lines stay clear of labels.
    if (leafCells.length > 0) {
      const railY = leafGridTop - 10;
      const busX = x + 40;
      for (const c of leafCells) {
        const spineX = c.x - CELL_W / 2 + 10;
        routed.push({
          kind: c.kind,
          srcIdx: idx,
          dstIdx: c.to,
          points: [[x, py], [busX, py], [busX, railY], [spineX, railY], [spineX, c.y], [c.x, c.y]],
        });
      }
    }
    return { height, y: py };
  };

  let cursor = PAD_Y;
  for (const r of roots) {
    if (placed[r]) continue;
    const res = layoutNode(r, 0, cursor);
    cursor += res.height + ROOT_GAP;
  }
  const height = Math.max(240, cursor - ROOT_GAP + PAD_Y);

  // Extra (non-tree) edges are drawn as direct links, not part of the layout.
  for (const l of validLinks) {
    if (usedTree.has(`${l.a}>${l.b}`)) continue;
    const a = placed[l.a];
    const b = placed[l.b];
    if (!a || !b) continue;
    routed.push({ kind: l.kind, srcIdx: l.a, dstIdx: l.b, points: [[a.x, a.y], [b.x, b.y]] });
  }

  return {
    nodes: placed.filter((p): p is PlacedNode => Boolean(p)),
    edges: routed,
    height,
  };
}

export function GraphScreen(props: { onOpenAutonomous?: () => void }) {
  const [tasks, setTasks] = useState<V2TaskLite[]>([]);
  const [picked, setPicked] = useKept("graph.taskId", "");
  // The kept pick may name a task deleted since; never request one the
  // server no longer lists.
  const taskId = tasks.some((t) => t.id === picked) ? picked : "";
  const [mode, setMode] = useState<ViewMode>("exploration");
  const [nodes, setNodes] = useState<GraphNode[]>([]);
  const [goals, setGoals] = useState<GraphGoal[]>([]);
  const [edges, setEdges] = useState<Array<{ src: string; dst: string; edge: string }>>([]);
  const [anchors, setAnchors] = useState<Record<string, string[]>>({});
  const [coverage, setCoverage] = useState<CoverageRow[]>([]);
  const [counts, setCounts] = useState<{ tested: number; untested: number; out_of_scope: number } | null>(null);
  const [selected, setSelected] = useState<{ id: string; kind: string; title: string; detail: Array<[string, string]> } | null>(null);
  const [traces, setTraces] = useState<GraphTrace[]>([]);
  const [hidden, setHidden] = useState<Record<string, boolean>>({});
  const [error, setError] = useState("");
  useErrorToast(error);
  // Corpus import (reference parity): paste a list, preview, then import.
  const [corpusText, setCorpusText] = useKept("graph.corpusText", "");
  const [corpusContain, setCorpusContain] = useKept("graph.corpusContain", "");
  const [corpusOpen, setCorpusOpen] = useKept("graph.corpusOpen", false);
  const [corpusBusy, setCorpusBusy] = useState(false);
  const [corpusReport, setCorpusReport] = useState<CorpusReport | null>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const wrapRef = useRef<HTMLDivElement>(null);
  const [canvasW, setCanvasW] = useState(880);
  const [themeTick, setThemeTick] = useState(0);
  const sigRef = useRef("");

  const refresh = useCallback(async () => {
    if (!taskId) return;
    try {
      if (mode === "exploration") {
        const g = await api.graphExploration(taskId);
        const sig = JSON.stringify([taskId, "exploration", g.goals ?? [], g.nodes ?? [], g.edges ?? [], g.anchors ?? {}]);
        if (sig !== sigRef.current) {
          sigRef.current = sig;
          setNodes(g.nodes ?? []);
          setGoals(g.goals ?? []);
          setEdges(g.edges ?? []);
          setAnchors(g.anchors ?? {});
        }
      } else {
        const c = await api.graphCoverage(taskId);
        const sig = JSON.stringify([taskId, "coverage", c.rows ?? [], c.counts ?? null]);
        if (sig !== sigRef.current) {
          sigRef.current = sig;
          setCoverage(c.rows ?? []);
          setCounts(c.counts ?? null);
        }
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
      setPicked((cur) => (ts.some((t) => t.id === cur) ? cur : ts[0]?.id ?? ""));
    }).catch(() => { /* v2 off */ });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => {
    void refresh();
    const t = setInterval(() => void refresh(), 2500);
    return () => clearInterval(t);
  }, [refresh]);

  // Track the panel width so the grid can adapt to the available space.
  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const update = () => {
      const w = Math.round(el.clientWidth);
      if (w > 0) setCanvasW((cur) => (Math.abs(cur - w) > 1 ? w : cur));
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    window.addEventListener("resize", update);
    return () => {
      ro.disconnect();
      window.removeEventListener("resize", update);
    };
  }, []);

  // Repaint when the theme toggles: colors are resolved from live CSS vars.
  useEffect(() => {
    const mo = new MutationObserver(() => setThemeTick((t) => t + 1));
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return () => mo.disconnect();
  }, []);

  // Build stable, ordered node/link lists from the data and filters.
  // Exploration links come from stored edges, the stored goal dependency
  // chain (goals.depends_on + the root "Task started" node) and a fallback
  // root link for legacy orphan tool facts. Coverage links are the stored
  // parent_id chain of the asset graph.
  const graphData = useMemo(() => {
    const linkSet = new Map<string, EdgeSpec>();
    const addLink = (visible: Set<string>, src: string, dst: string, kind: string) => {
      if (!src || !dst || src === dst || !visible.has(src) || !visible.has(dst)) return;
      const key = `${src}|${dst}`;
      if (linkSet.has(key)) return; // first (most specific) relation wins
      linkSet.set(key, { src, dst, kind });
    };
    if (mode === "exploration") {
      const items: SimNode[] = [];
      const seen = new Set<string>();
      const add = (id: string, title: string, kind: string, opts?: { pinned?: boolean; createdBy?: string }) => {
        if (!id || seen.has(id) || hidden[kind]) return;
        seen.add(id);
        items.push({ id, title, kind, pinned: opts?.pinned, createdBy: opts?.createdBy });
      };
      goals.forEach((g) => add(g.id, g.title, "goal", { pinned: true, createdBy: "planner" }));
      nodes.forEach((n) => add(n.id, n.title, n.kind, { pinned: n.kind === "goal", createdBy: n.created_by }));
      const rank = (kind: string) => {
        const i = EXPLORATION_ORDER.indexOf(kind);
        return i < 0 ? EXPLORATION_ORDER.length : i;
      };
      items.sort((a, b) => rank(a.kind) - rank(b.kind));
      const visible = new Set(items.map((n) => n.id));
      for (const e of edges) addLink(visible, e.src, e.dst, e.edge);
      const rootId = nodes.find((n) => n.kind === "goal" && n.created_by === "engine" && visible.has(n.id))?.id;
      const goalIds = new Set(goals.map((g) => g.id).filter((id) => visible.has(id)));
      for (const g of goals) {
        if (!visible.has(g.id)) continue;
        const deps = (g.depends_on ?? []).filter((id) => goalIds.has(id));
        if (deps.length > 0) {
          for (const dep of deps) addLink(visible, dep, g.id, "depends_on");
        } else if (rootId && rootId !== g.id) {
          addLink(visible, rootId, g.id, "spawns");
        }
      }
      // Legacy orphan tool facts / hints / findings attach to the task root
      // so no visible node floats without a connection.
      if (rootId) {
        const connected = new Set<string>();
        for (const l of edges) {
          if (visible.has(l.src) && visible.has(l.dst)) {
            connected.add(l.src);
            connected.add(l.dst);
          }
        }
        for (const g of goals) {
          if (visible.has(g.id)) {
            connected.add(g.id);
            for (const d of g.depends_on ?? []) if (goalIds.has(d)) connected.add(d);
          }
        }
        for (const n of items) {
          if (n.id === rootId || connected.has(n.id)) continue;
          addLink(visible, rootId, n.id, n.kind === "fact" ? "yields" : "derived_from");
        }
      }
      // anchors inform the inspector, not the layout
      void anchors;
      return { items, links: [...linkSet.values()] };
    }
    const items: SimNode[] = [];
    const seen = new Set<string>();
    for (const r of coverage) {
      if (hidden[r.state] || hidden[r.asset.kind] || seen.has(r.asset.id)) continue;
      seen.add(r.asset.id);
      items.push({ id: r.asset.id, title: r.asset.value, kind: r.state });
    }
    const rank = (kind: string) => {
      const i = COVERAGE_ORDER.indexOf(kind);
      return i < 0 ? COVERAGE_ORDER.length : i;
    };
    items.sort((a, b) => rank(a.kind) - rank(b.kind));
    const visible = new Set(items.map((n) => n.id));
    for (const r of coverage) {
      if (!r.asset.parent_id) continue;
      addLink(visible, r.asset.parent_id, r.asset.id, "parent");
    }
    return { items, links: [...linkSet.values()] };
  }, [mode, nodes, goals, edges, coverage, hidden, anchors]);

  const layout = useMemo(
    () => layoutGraph(graphData.items, graphData.links, canvasW),
    [graphData, canvasW],
  );
  const layoutRef = useRef(layout);
  layoutRef.current = layout;

  // Redraw only when the data, width, selection, or theme changes. No
  // animation loop and no force simulation means the graph stays still.
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const width = canvas.clientWidth || canvasW;
    const height = layout.height;
    canvas.width = Math.max(1, Math.round(width * dpr));
    canvas.height = Math.max(1, Math.round(height * dpr));
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    const styles = getComputedStyle(canvas);
    const lineColor = styles.getPropertyValue("--line").trim() || "#333";
    const textColor = styles.getPropertyValue("--text").trim() || "#e7e7e7";
    const muted = styles.getPropertyValue("--muted").trim() || "#888";

    // edges first, under the node circles
    const selIdx = selected ? layout.nodes.findIndex((n) => n.id === selected.id) : -1;
    for (const e of layout.edges) {
      const color = resolvedEdgeColor(canvas, e.kind);
      const incident = selIdx >= 0 && (e.srcIdx === selIdx || e.dstIdx === selIdx);
      const alpha = selIdx >= 0 ? (incident ? 1 : 0.26) : 0.85;
      const lw = incident ? 2.4 : 1.6;
      const dstNode = layout.nodes[e.dstIdx];
      const dstR = dstNode ? (NODE_RADIUS[dstNode.kind] ?? 6) : 6;
      strokeRoutedEdge(ctx, e.points, color, lw, alpha, dstR);
    }

    // node circles
    for (const node of layout.nodes) {
      const r = NODE_RADIUS[node.kind] ?? 6;
      const sel = selected?.id === node.id;
      ctx.beginPath();
      ctx.arc(node.x, node.y, r + (sel ? 3 : 0), 0, Math.PI * 2);
      ctx.fillStyle = resolvedColor(canvas, node.kind);
      ctx.fill();
      if (sel) {
        ctx.strokeStyle = textColor;
        ctx.lineWidth = 1.5;
        ctx.stroke();
      } else if (node.pinned) {
        ctx.strokeStyle = lineColor;
        ctx.lineWidth = 1;
        ctx.stroke();
      }
    }
    // labels
    ctx.textAlign = "center";
    ctx.textBaseline = "alphabetic";
    ctx.font = "10px ui-sans-serif, system-ui";
    for (const node of layout.nodes) {
      const r = NODE_RADIUS[node.kind] ?? 6;
      const sel = selected?.id === node.id;
      ctx.fillStyle = sel ? textColor : muted;
      ctx.fillText(fitLabel(ctx, node.title, node.labelMax), node.x, node.y + r + 13);
    }
  }, [layout, selected, canvasW, themeTick]);

  const pick = (ev: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const x = ev.clientX - rect.left;
    const y = ev.clientY - rect.top;
    let best: PlacedNode | null = null;
    let bestD = 400;
    for (const node of layoutRef.current.nodes) {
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
      setSelected({ id: best.id, kind: "kind" in (node ?? {}) ? (node as GraphNode).kind : "goal", title: best.title, detail });
      // acceptance: click an intent -> see its traces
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
        id: a.id,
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
    <header className="scr-head">
      <h2>{mode === "exploration" ? "Exploration graph" : "Coverage"}</h2>
      <Help about="this view">
          {mode === "exploration"
            ? "What the engine actually explored for this task - goals, worker intents, facts, findings and hints, wired by the planner's edges."
            : "Every asset the company graph knows, colored by what this task did to it. Untested is the honest default."}
        </Help>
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
        <button className="b sm" onClick={() => setCorpusOpen((v) => !v)}>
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
            <button className="b" disabled={corpusBusy || !corpusText.trim()} onClick={() => void importCorpus(true)}>
              Preview
            </button>
            <button className="b main" disabled={corpusBusy || !corpusText.trim()} onClick={() => void importCorpus(false)}>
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
            <select value={taskId} onChange={(e) => { setPicked(e.target.value); setSelected(null); setTraces([]); }}>
              {tasks.length === 0 && <option value="">no v2 tasks yet</option>}
              {tasks.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.id.slice(0, 8)} · {t.target} · {t.status}
                </option>
              ))}
            </select>
          </label>
          <div style={{ display: "flex", gap: 8 }}>
            <button className={`b${mode === "exploration" ? " active" : ""}`} onClick={() => setMode("exploration")}>Exploration</button>
            <button className={`b${mode === "coverage" ? " active" : ""}`} onClick={() => setMode("coverage")}>Coverage</button>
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
        {layout.edges.length > 0 && (
          <div style={{ display: "flex", flexWrap: "wrap", gap: 14, marginTop: 9, alignItems: "center" }}>
            {Array.from(new Set(layout.edges.map((e) => e.kind))).map((k) => (
              <span key={k} className="muted small" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <span
                  aria-hidden="true"
                  style={{ display: "inline-block", width: 18, height: 2, borderRadius: 1, background: edgeColorFor(k) }}
                />
                {EDGE_LABELS[k] ?? k.replace(/_/g, " ")}
              </span>
            ))}
          </div>
        )}
      </div>

      <div className="graph-split">
        <div className="panel" style={{ position: "relative" }}>
          <div ref={wrapRef} style={{ position: "relative" }}>
            <canvas
              ref={canvasRef}
              onClick={pick}
              style={{ width: "100%", height: layout.height, display: "block", cursor: "pointer" }}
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
                  <button className="b" onClick={props.onOpenAutonomous}>Open Autonomous</button>
                )}
              </div>
            )}
          </div>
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
