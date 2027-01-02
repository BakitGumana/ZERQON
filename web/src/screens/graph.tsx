import type React from "react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Help } from "../components/frame";
import { useErrorToast } from "../components/toast";
import { useKept } from "../hooks/useKept";
import { api, type CorpusReport, type CoverageRow, type GraphAsset, type GraphGoal, type GraphNode, type GraphTrace, type SurfaceGraph, type SurfaceNode, type V2TaskLite } from "../api";
import { atTime, hideNodes, isFlaw, layoutMap, rankOf, routeTo, SEVERITIES, type MapLink, type MapNode, type Severity, type Tone } from "./graphlayout";
import { GraphMap } from "./graphmap";
import { calm } from "./graphpaint";
import { Evidence, FindBox, HintBox, ReplayBar, type RepeaterSeed } from "./graphpanel";

// The exploration graph and the per-task coverage ledger, drawn as one map:
// the target in the middle and a cluster per goal (or per host) around it.
// graphlayout.ts places the nodes, graphmap.tsx paints them; this screen turns
// the engine's rows into nodes and explains the one that is selected.

type ViewMode = "exploration" | "coverage";

const KIND_NAMES: Record<string, string> = {
  finding: "vulnerability", root_domain: "domain", ip: "IP address", out_of_scope: "out of scope",
};
const kindName = (k: string) => KIND_NAMES[k] ?? k.replace(/_/g, " ");

const EDGE_LABELS: Record<string, [string, string]> = { // read from the source, from the destination
  spawns: ["started", "started by"],
  yields: ["found", "found by"],
  derived_from: ["led to", "derived from"],
  depends_on: ["needed by", "depends on"],
  proves: ["proves", "proved by"],
  parent: ["contains", "part of"],
};

const KEY: Record<ViewMode, Array<[Tone, string]>> = {
  exploration: [["done", "done"], ["live", "under way"], ["open", "not reached"], ["out", "dropped or failed"]],
  coverage: [["done", "tested"], ["open", "untested"], ["out", "out of scope"]],
};

const COVERAGE_TONE: Record<CoverageRow["state"], Tone> = { tested: "done", untested: "open", out_of_scope: "out" };

function nodeTone(kind: string, status: string | undefined): Tone {
  if (kind === "intent") {
    if (status === "done") return "done";
    if (status === "claimed") return "live";
    return status === "failed" || status === "dead" || status === "dropped" ? "out" : "open";
  }
  if (kind === "fact") return status === "superseded" ? "out" : "done";
  return "open";
}

// The autonomous engine calls a proven finding "verified", the older scanner
// "vulnerable". Whatever else a finding is called, it is still a finding: only
// one the operator closed steps back.
function findingTone(f: SurfaceNode): Tone {
  if (f.status === "false_positive" || f.status === "ignored" || f.status === "fixed") return "out";
  return f.verdict === "verified" || f.verdict === "vulnerable" || f.status === "confirmed" ? "hit" : "maybe";
}

// Severity decides the colour and the size of a vulnerability's star.
const BOOST: Record<Severity, number> = { critical: 1.4, high: 1.2, medium: 1, low: 0.9, info: 0.85 };
const sevOf = (f: SurfaceNode): Severity => SEVERITIES.find((s) => s === f.severity?.toLowerCase()) ?? "info";
const looks = (sev: Severity) => ({ sev, boost: BOOST[sev] });
const tint = (sev: Severity) => ({ "--sev": `var(--gm-${sev})` }) as React.CSSProperties;
const findingStar = (f: SurfaceNode): MapNode => {
  const tone = findingTone(f);
  return { id: f.id, title: f.label, tone, ...looks(sevOf(f)), find: f.refs?.url, log: [[ms(f.created_at), tone]] };
};

const ms = (t?: string) => { const v = Date.parse(t ?? ""); return Number.isNaN(v) ? 0 : v; };

// What the Surface route adds: findings with their proof, and when workers
// really started and finished each intent.
type Extra = { findings: SurfaceNode[]; proofs: Record<string, SurfaceNode[]>; ran: Record<string, { from: number; to: number }>; status: string };
const NO_EXTRA: Extra = { findings: [], proofs: {}, ran: {}, status: "" };

function extraOf(s: SurfaceGraph): Extra {
  const byId = new Map(s.nodes.map((n) => [n.id, n]));
  const proofs: Extra["proofs"] = {};
  for (const e of s.edges ?? []) {
    const proof = e.kind === "evidenced_by" ? byId.get(e.to) : undefined;
    if (proof) (proofs[e.from] ??= []).push(proof);
  }
  const ran: Extra["ran"] = {};
  for (const n of s.nodes) if (n.kind === "intent" && n.started_at) ran[n.id] = { from: ms(n.started_at), to: ms(n.finished_at) };
  return { findings: s.nodes.filter((n) => n.kind === "finding"), proofs, ran, status: s.task?.status ?? "" };
}

const bareHost = (target: string) => target.replace(/^[a-z]+:\/\//i, "").replace(/\/+$/, "");

// An endpoint hangs from its host already, so its path is the part worth reading.
function assetTitle(a: GraphAsset): string {
  if (a.kind !== "endpoint") return bareHost(a.value);
  const path = a.value.replace(/^[a-z]+:\/\/[^/]+/i, "");
  return path && path !== "/" ? path : bareHost(a.value);
}

type Detail = { title: string; rows: Array<[string, string]> };

export function GraphScreen(props: { onOpenAutonomous?: () => void; onSendToRepeater?: (seed: RepeaterSeed) => void }) {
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
  const [extra, setExtra] = useState<Extra>(NO_EXTRA);
  const { findings } = extra;
  const running = extra.status === "running" || extra.status === "draining";
  const [query, setQuery] = useState("");
  const [onlySev, setOnlySev] = useState<Severity | null>(null); // show just this severity
  const [dive, setDive] = useState<string | null>(null); // only this node and what hangs from it
  const [replaying, setReplaying] = useState(false);
  const [time, setTime] = useState<number | null>(null); // the moment shown, null = now
  const [spin, setSpin] = useKept("graph.spin", !calm());
  const [selected, setSelected] = useState<string | null>(null);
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
  const sigRef = useRef("");

  const viewKey = `${taskId}|${mode}`;
  const viewRef = useRef(viewKey);
  viewRef.current = viewKey;
  const [loaded, setLoaded] = useState(""); // the view the data on screen belongs to
  const refresh = useCallback(async () => {
    if (!taskId) return;
    const key = `${taskId}|${mode}`;
    // The exploration graph does not store findings; they come from Surface.
    // The map is still worth drawing without them.
    const found = api.taskSurface(taskId).then(extraOf).catch(() => null);
    try {
      const g = mode === "exploration" ? await api.graphExploration(taskId) : null;
      const c = mode === "coverage" ? await api.graphCoverage(taskId) : null;
      const f = await found;
      if (viewRef.current !== key) return; // the operator moved on meanwhile
      const sig = JSON.stringify([key, g, c, f]);
      if (sig !== sigRef.current) {
        sigRef.current = sig;
        if (g) {
          setNodes(g.nodes ?? []);
          setGoals(g.goals ?? []);
          setEdges(g.edges ?? []);
          setAnchors(g.anchors ?? {});
        }
        if (c) {
          setCoverage(c.rows ?? []);
          setCounts(c.counts ?? null);
        }
        setExtra(f ?? NO_EXTRA);
        setLoaded(key);
      }
      setError("");
    } catch (e) {
      if (viewRef.current === key) setError(String(e));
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

  // Rows -> nodes and links. Exploration links are the stored edges plus the
  // goals' dependency chain; coverage links are the assets' parents.
  const graph = useMemo(() => {
    const items: MapNode[] = [];
    const kinds = new Map<string, string>();
    const links: MapLink[] = [];
    const add = (kind: string, n: MapNode) => {
      if (!n.id || kinds.has(n.id)) return;
      kinds.set(n.id, kind);
      items.push(n);
    };
    const task = tasks.find((t) => t.id === taskId);
    const target = bareHost(task?.target ?? "");
    if (loaded !== viewKey) return { items, links, kinds, target, center: undefined };
    if (mode === "exploration") {
      const root = nodes.find((n) => n.kind === "goal" && n.created_by === "engine")?.id;
      const busy = new Set(edges.filter((e) => e.edge === "spawns").map((e) => e.src));
      const status = new Map(goals.map((g) => [g.id, g.status as string]));
      const goalTone = (id: string, own?: string): Tone => {
        const st = status.get(id) ?? own;
        return st === "proved" ? "done" : st === "abandoned" ? "out" : busy.has(id) ? "live" : "open";
      };
      // When each goal first had work. When it was proved is not recorded, so a
      // replay shows it under way until the present.
      const born = new Map(nodes.map((n) => [n.id, ms(n.created_at)]));
      const begun = new Map<string, number>();
      for (const e of edges) {
        const at = born.get(e.dst);
        if (e.edge === "spawns" && at !== undefined) begun.set(e.src, Math.min(at, begun.get(e.src) ?? Infinity));
      }
      const goalLog = (id: string, at: number): MapNode["log"] => {
        const from = begun.get(id);
        return from === undefined ? [[at, "open"]] : [[at, "open"], [Math.max(at, from), "live"]];
      };
      const nodeLog = (n: GraphNode, tone: Tone): MapNode["log"] => {
        const at = ms(n.created_at);
        const ran = extra.ran[n.id];
        if (n.kind !== "intent" || !ran) return [[at, tone]];
        const log: Array<[number, Tone]> = [[at, "open"], [Math.max(at, ran.from), "live"]];
        if (tone !== "live") log.push([Math.max(at, ran.from, ran.to), tone]);
        return log;
      };
      for (const g of goals) add("goal", { id: g.id, title: g.title, tone: goalTone(g.id), hub: true, log: goalLog(g.id, ms(g.created_at)) });
      for (const n of nodes) {
        if (n.kind === "goal") {
          add("goal", { id: n.id, title: n.title, tone: goalTone(n.id, n.status), hub: n.id !== root, log: n.id === root ? undefined : goalLog(n.id, ms(n.created_at)) });
          continue;
        }
        const tone = nodeTone(n.kind, n.status);
        const probe = n.kind === "intent";
        add(n.kind, { id: n.id, title: n.title, tone, find: n.body, probe, working: probe && running && tone === "live", log: nodeLog(n, tone) });
      }
      for (const e of edges) links.push({ src: e.src, dst: e.dst, kind: e.edge });
      for (const g of goals) for (const d of g.depends_on ?? []) links.push({ src: d, dst: g.id, kind: "depends_on" });
      for (const f of findings) {
        add("finding", findingStar(f));
        if (f.refs?.intent_id) links.push({ src: f.refs.intent_id, dst: f.id, kind: "yields" });
      }
      return { items, links, kinds, target, center: root };
    }
    // An asset shows the worst thing found on it, tested or not.
    const worst = new Map<string, { tone: Tone; sev: Severity; at: number }>();
    for (const f of findings) {
      const id = f.refs?.asset_id;
      const [tone, sev] = [findingTone(f), sevOf(f)];
      if (!id || tone === "out") continue;
      const had = worst.get(id);
      const by = had ? SEVERITIES.indexOf(sev) - SEVERITIES.indexOf(had.sev) : -1;
      if (by < 0 || (by === 0 && tone === "hit" && had?.tone !== "hit")) worst.set(id, { tone, sev, at: ms(f.created_at) });
    }
    const since = ms(task?.created_at); // older assets were known when the task began
    const ids = new Set(coverage.map((r) => r.asset.id));
    const roots = coverage.filter((r) => !r.asset.parent_id || !ids.has(r.asset.parent_id));
    for (const r of coverage) {
      const bad = worst.get(r.asset.id);
      const own = COVERAGE_TONE[r.state];
      const start = Math.max(since, ms(r.asset.created_at));
      const log: Array<[number, Tone]> = [[start, own]];
      if (own !== "open" && ms(r.updated_at) > start) log.splice(0, 1, [start, "open"], [ms(r.updated_at), own]);
      if (bad) {
        const at = Math.max(start, bad.at);
        log.splice(0, log.length, ...log.filter(([t]) => t < at), [at, bad.tone]);
      }
      add(r.asset.kind, { id: r.asset.id, title: assetTitle(r.asset), find: r.asset.value, tone: bad?.tone ?? own, ...(bad && looks(bad.sev)), log });
      if (r.asset.parent_id) links.push({ src: r.asset.parent_id, dst: r.asset.id, kind: "parent" });
    }
    // One domain is the target itself; several get a cluster each around it.
    const only = roots.length === 1 ? roots[0].asset : null;
    // A finding on the target itself, or on nothing the map shows, would be
    // lost in the sun, so it gets a star of its own.
    for (const f of findings) {
      const on = f.refs?.asset_id;
      if (findingTone(f) === "out" || (on && ids.has(on) && on !== only?.id)) continue;
      add("finding", findingStar(f));
      if (only) links.push({ src: only.id, dst: f.id, kind: "yields" });
    }
    return { items, links, kinds, target: only ? assetTitle(only) : target, center: only?.id };
  }, [mode, nodes, goals, edges, coverage, findings, extra, running, tasks, taskId, loaded, viewKey]);

  const whole = useMemo(() => {
    const states = new Map(coverage.map((r) => [r.asset.id, r.state as string]));
    const shown = hideNodes(graph.items, graph.links, (n) =>
      n.id !== graph.center && Boolean(hidden[(mode === "coverage" ? states.get(n.id) : graph.kinds.get(n.id)) ?? ""]));
    return { ...shown, layout: layoutMap(shown.items, shown.links, graph.target, graph.center) };
  }, [graph, hidden, mode, coverage]);

  // Diving into a node makes it the sun of a universe of its own.
  const inside = useMemo(() => {
    const { nodes: all } = whole.layout;
    const at = dive ? all.findIndex((n) => n.id === dive) : -1;
    if (at <= 0 || !all.some((n) => n.up === at)) return null; // gone, hidden or empty: show everything
    const keep = new Set([dive]);
    const within = (i: number): boolean => i > 0 && (i === at || within(all[i].up));
    all.forEach((n, i) => { if (within(i)) keep.add(n.id); });
    return layoutMap(whole.items.filter((n) => keep.has(n.id)), whole.links, all[at].title, dive ?? undefined);
  }, [whole, dive]);
  const settled = inside ?? whole.layout;
  const layout = useMemo(() => (time === null ? settled : atTime(settled, time)), [settled, time]);
  const times = useMemo(() =>
    [...new Set(settled.nodes.flatMap((n) => n.node?.log?.map(([t]) => t) ?? []))].filter((t) => t > 0).sort((a, b) => a - b), [settled]);

  const openNode = (id: string) => {
    const { nodes: all } = whole.layout;
    const i = all.findIndex((n) => n.id === id);
    if (i < 0) return;
    if (i === 0 || id === dive) { setDive(null); return; }
    // a leaf has nothing of its own to show, so open what it hangs from
    const to = all.some((n) => n.up === i) ? i : all[i].up;
    setDive(to > 0 ? all[to].id : null);
    select(null); // a selection would dim what was just opened
  };

  // Whatever is new or changed since the last look gets a ring.
  const [pulses, setPulses] = useState<Map<string, number>>(new Map());
  const before = useRef<{ key: string; tones: Map<string, Tone> } | null>(null);
  const momentKey = `${viewKey}|${dive ?? ""}|${time === null ? "now" : "then"}|${loaded === viewKey}`;
  useEffect(() => {
    const shown = time === null ? graph.items.map((n): [string, Tone] => [n.id, n.tone])
      : layout.nodes.flatMap((n): Array<[string, Tone]> => (n.node && !n.gone ? [[n.id, n.node.tone]] : []));
    const was = before.current;
    before.current = { key: momentKey, tones: new Map(shown) };
    if (was?.key !== momentKey) return;
    const now = performance.now();
    const fresh = shown.filter(([id, tone]) => was.tones.get(id) !== tone).slice(0, 200);
    if (fresh.length > 0) setPulses((old) => new Map([...[...old].filter(([, t]) => now - t < 2000), ...fresh.map(([id]): [string, number] => [id, now])]));
  }, [graph, layout, time, momentKey]);

  const selectedRef = useRef<string | null>(null);
  const select = (id: string | null) => {
    setSelected(id);
    setTraces([]);
    selectedRef.current = id;
    // an intent also shows what its worker did
    if (!id || graph.kinds.get(id) !== "intent") return;
    api.taskTraces(taskId)
      .then((r) => { if (selectedRef.current === id) setTraces((r.traces ?? []).filter((t) => t.intent_id === id)); })
      .catch(() => { /* the node's own detail still stands */ });
  };

  const leave = () => { select(null); setDive(null); setTime(null); setReplaying(false); setOnlySev(null); setPulses(new Map()); };

  const here = layout.nodes.filter((n) => !n.gone);
  // Search, and the round trip along the vulnerabilities, worst first.
  const words = query.trim().toLowerCase();
  const matches = words ? here.filter((n) => `${n.title} ${n.node?.title ?? ""} ${n.node?.find ?? ""}`.toLowerCase().includes(words)).map((n) => n.id) : [];
  const flawed = here.filter((n) => n.tier > 0 && isFlaw(n.node))
    .sort((a, b) => rankOf(a.node) - rankOf(b.node) || Number(b.node?.tone === "hit") - Number(a.node?.tone === "hit"));
  const perSev = SEVERITIES.map((sev) => ({ sev, count: flawed.filter((n) => (n.node?.sev ?? "info") === sev).length })).filter((x) => x.count > 0);
  const shownSev = onlySev && perSev.some((x) => x.sev === onlySev) ? onlySev : null; // none left: show everything again
  const flaws = flawed.filter((n) => !shownSev || (n.node?.sev ?? "info") === shownSev).map((n) => n.id);
  // the key only lists the severities this map has
  const key: Array<[Tone, string, Severity?]> = [...KEY[mode], ...perSev.map(({ sev }): [Tone, string, Severity] => ["hit", sev, sev]),
    ...(flawed.some((n) => n.node?.tone === "maybe") ? [["maybe", "hollow = not confirmed"] as [Tone, string]] : [])];
  const step = (list: string[], by: 1 | -1) => {
    if (list.length === 0) return;
    const at = selected ? list.indexOf(selected) : -1;
    select(list[at < 0 ? (by > 0 ? 0 : list.length - 1) : (at + by + list.length) % list.length]);
  };
  const flawAt = selected ? flaws.indexOf(selected) : -1;
  const way = flawAt >= 0 && selected ? routeTo(layout, selected).map((i) => layout.nodes[i]) : [];
  const route = new Set(way.map((n) => n.id));
  const focus = new Set<string>(words ? matches : []);
  if (!words && shownSev) { // the picked vulnerabilities and the way to each
    const at = new Map(layout.nodes.map((n, i) => [n.id, i]));
    for (const id of flaws) for (let i = at.get(id) ?? -1; i >= 0 && !focus.has(layout.nodes[i].id); i = layout.nodes[i].up) focus.add(layout.nodes[i].id);
  }
  if (selected && here.some((n) => n.id === selected)) {
    focus.add(selected);
    for (const id of route) focus.add(id);
    if (route.size === 0) for (const l of layout.lines) {
      const [a, b] = [layout.nodes[l.from].id, layout.nodes[l.to].id];
      if (a === selected) focus.add(b);
      if (b === selected) focus.add(a);
    }
  }
  // the same sets keep their identity, so the map only repaints on a change
  const litKey = words || focus.size > 0 ? [...focus].join("\n") : null;
  const lit = useMemo(() => (litKey === null ? null : new Set(litKey.split("\n"))), [litKey]);
  const routeKey = [...route].join("\n");
  const litRoute = useMemo(() => new Set(routeKey.split("\n")), [routeKey]);

  const detail = ((): Detail | null => {
    if (!selected) return null;
    const when = (t?: string) => (t ? new Date(t).toLocaleString() : "-");
    const row = mode === "coverage" ? coverage.find((r) => r.asset.id === selected) : undefined;
    if (row) {
      const on = findings.filter((f) => f.refs?.asset_id === selected);
      return {
        title: row.asset.value,
        rows: [
          ["kind", kindName(row.asset.kind)],
          ["coverage", kindName(row.state)],
          ...on.map((f): [string, string] => [[f.severity, f.verdict].filter(Boolean).join(" ") || "finding", f.label]),
          ["dedup key", row.asset.dedup_key || "-"],
          ["last intent", row.last_intent_id ? row.last_intent_id.slice(0, 8) : "-"],
          ["updated", when(row.updated_at)],
        ],
      };
    }
    const f = findings.find((n) => n.id === selected);
    if (f) {
      const rows: Array<[string, string]> = [["kind", "vulnerability"], ["severity", f.severity || "-"], ["verdict", f.verdict || "-"], ["status", f.status || "-"]];
      if (f.refs?.url) rows.push(["url", f.refs.url]);
      if (f.detail) rows.push(["detail", f.detail]);
      return { title: f.label, rows };
    }
    if (mode === "coverage") return null;
    const goal = goals.find((g) => g.id === selected);
    const node = nodes.find((n) => n.id === selected);
    if (!goal && !node) return null;
    const rows: Array<[string, string]> = [["kind", goal ? "goal" : node?.kind ?? "-"], ["status", goal?.status || node?.status || "-"]];
    if (node?.created_by) rows.push(["by", node.created_by]);
    rows.push(["at", when(node?.created_at ?? goal?.created_at)]);
    const body = node?.body || goal?.body;
    if (body) rows.push(["body", body]);
    const anchored = anchors[selected] ?? [];
    if (anchored.length > 0) rows.push(["anchored assets", String(anchored.length)]);
    return { title: goal?.title ?? node?.title ?? "", rows };
  })();
  const shownIds = new Map(layout.nodes.map((n) => [n.id, n.title]));
  const related = selected ? graph.links.flatMap((l) => {
    const other = l.src === selected ? l.dst : l.dst === selected ? l.src : null;
    if (!other || !shownIds.has(other)) return [];
    const says = EDGE_LABELS[l.kind] ?? [l.kind, l.kind];
    return [{ id: other, says: says[l.src === selected ? 0 : 1], title: shownIds.get(other) ?? other }];
  }) : [];

  // Evidence belongs to findings; an asset shows what was found on it.
  const shownFindings = selected ? findings.filter((f) => f.id === selected || (mode === "coverage" && f.refs?.asset_id === selected)) : [];
  const assetURL = mode === "coverage" && shownFindings.length === 0
    ? coverage.find((r) => r.asset.id === selected && r.state !== "out_of_scope" && /^https?:/i.test(r.asset.value))?.asset.value : undefined;
  const about = (() => {
    if (!selected) return "";
    const kind = kindName(graph.kinds.get(selected) ?? "node");
    const from = graph.kinds.get(selected) !== "intent" && graph.links.find((l) => l.dst === selected && graph.kinds.get(l.src) === "intent")?.src;
    return `${kind} ${selected.replace(/^finding:/, "")}${from ? ` (from intent ${from})` : ""}`;
  })();
  const holds = selected !== null && selected !== dive && whole.layout.nodes.some((n) => n.up > 0 && whole.layout.nodes[n.up].id === selected);

  const card = (id: string) => {
    const n = layout.nodes.find((x) => x.id === id);
    const kind = graph.kinds.get(id);
    const flaw = isFlaw(n?.node) && n?.node?.sev;
    // what was found on an asset, worst first
    const on = mode === "coverage" ? findings.filter((f) => f.refs?.asset_id === id && findingTone(f) !== "out").sort((a, b) => SEVERITIES.indexOf(sevOf(a)) - SEVERITIES.indexOf(sevOf(b))) : [];
    const tone = flaw ? (n?.node?.tone === "hit" ? "confirmed" : "not confirmed yet") : KEY[mode].find(([t]) => t === n?.node?.tone)?.[1];
    return (
      <>
        <b>{n?.node?.find && mode === "coverage" ? n.node.find : n?.title}</b>
        {flaw && <span className="gm-sevs" style={tint(flaw)}><b>{flaw} · {tone}</b></span>}
        {on.slice(0, 4).map((f) => <span key={f.id} className="gm-sevs" style={tint(sevOf(f))}><b>{f.label}</b></span>)}
        {on.length > 4 && <span className="muted">and {on.length - 4} more</span>}
        <span className="muted">{[n?.tier === 0 && !dive ? "target" : kind && kindName(kind), n?.tier !== 0 && !flaw && tone].filter(Boolean).join(" · ")}</span>
      </>
    );
  };

  const [full, setFull] = useState(false);
  // The map fills the window by itself and takes the whole screen where the
  // browser allows that, so a refusal still leaves the large view.
  const toggleFull = () => {
    if (full && document.fullscreenElement) void document.exitFullscreen();
    // the whole page, not just the map, so messages still show on top of it
    if (!full) document.documentElement.requestFullscreen?.().catch(() => { /* refused */ });
    setFull(!full);
  };
  useEffect(() => {
    if (!full) return;
    const onChange = () => { if (!document.fullscreenElement) setFull(false); };
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape" && !e.defaultPrevented) setFull(false); };
    document.addEventListener("fullscreenchange", onChange);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("fullscreenchange", onChange);
      document.removeEventListener("keydown", onKey);
    };
  }, [full]);

  const header = (
    <header className="scr-head">
      <h2>{mode === "exploration" ? "Exploration map" : "Coverage map"}</h2>
      <Help about="this view">
          {mode === "exploration"
            ? "What the engine actually explored for this task. The target is the sun; drag to fly around it. Each goal is a star system holding the intents, facts and vulnerabilities that came out of it. A system glows brighter as more of its work is done, a comet runs to what a worker is on right now, and a line in the colour of its severity leads to each confirmed vulnerability. A hollow ring is one that is not confirmed yet. Point at a star for its name; double-click to open its system."
            : "Every asset the company graph knows, drawn by what this task did to it. Drag to fly around; double-click a host to open its system. A system glows brighter as more of it is tested. Assets start out as untested. Anything with a vulnerability on it takes the colour of the worst one, tested or not."}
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
      <div className="panel gm-bar">
          <label className="gm-task">
            <span className="muted small">Task</span>
            <select value={taskId} onChange={(e) => { setPicked(e.target.value); leave(); }}>
              {tasks.length === 0 && <option value="">no v2 tasks yet</option>}
              {tasks.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.id.slice(0, 8)} · {t.target} · {t.status}
                </option>
              ))}
            </select>
          </label>
          <div className="gm-modes">
            <button className={`b${mode === "exploration" ? " active" : ""}`} aria-pressed={mode === "exploration"} onClick={() => { setMode("exploration"); leave(); }}>Exploration</button>
            <button className={`b${mode === "coverage" ? " active" : ""}`} aria-pressed={mode === "coverage"} onClick={() => { setMode("coverage"); leave(); }}>Coverage</button>
          </div>
        <div className="gm-filter">
          {legendKinds.map((k) => (
            <button key={k} type="button" className={`chip${hidden[k] ? " off" : ""}`} aria-pressed={!hidden[k]} title={hidden[k] ? "Show on the map" : "Hide from the map"}
              onClick={() => setHidden((h) => ({ ...h, [k]: !h[k] }))}>
              {kindName(k)}
            </button>
          ))}
          <span className="muted small gm-count">
            {mode === "coverage"
              ? counts && `${counts.tested} tested · ${counts.untested} untested · ${counts.out_of_scope} out of scope`
              : goals.length > 0 && `${provedGoals} of ${goals.length} goals proved`}
          </span>
        </div>
      </div>

      <div className={`panel gm-host${full ? " full" : ""}`}>
        <GraphMap key={`${viewKey}|${inside ? dive : ""}`} layout={layout} selected={selected} onSelect={select} onOpen={openNode}
          legend={key} lit={lit} only={shownSev !== null} route={litRoute} pulses={pulses} spin={spin} card={card}
          caption={`${graph.target || "Task"} · ${mode} map${inside ? ` · ${inside.nodes[0].title}` : ""} · ${new Date(time ?? Date.now()).toLocaleString()}`}
          tools={<>
            <button type="button" className={`b sm${replaying ? " active" : ""}`} aria-pressed={replaying} title="Watch how the run unfolded"
              onClick={() => { setReplaying(!replaying); setTime(null); }}>Replay</button>
            <button type="button" className={`b sm${spin ? " active" : ""}`} aria-pressed={spin} title="Turn slowly while nobody touches it" onClick={() => setSpin(!spin)}>Spin</button>
            <button type="button" className={`b sm${full ? " active" : ""}`} onClick={toggleFull}>{full ? "Exit full screen" : "Full screen"}</button>
          </>}
          label={`${mode === "exploration" ? "Exploration" : "Coverage"} map of ${graph.target || "the task"}, ${here.length} nodes`} />
        {tasks.length > 0 && (
          <div className="gm-top">
            <FindBox query={query} onQuery={setQuery} at={selected ? matches.indexOf(selected) : -1} found={matches.length} onStep={(by) => step(matches, by)} />
            {flaws.length > 0 && (
              <div className="gm-step" role="group" aria-label="Vulnerabilities">
                <button type="button" className="b sm" aria-label="Previous vulnerability" onClick={() => step(flaws, -1)}>‹</button>
                <span className="small" role="status">{flawAt >= 0 ? `Vulnerability ${flawAt + 1} of ${flaws.length}` : `${flaws.length} ${flaws.length === 1 ? "vulnerability" : "vulnerabilities"}`}</span>
                <button type="button" className="b sm" aria-label="Next vulnerability" onClick={() => step(flaws, 1)}>›</button>
              </div>
            )}
            {perSev.length > 0 && (
              <div className="gm-step gm-sevs" role="group" aria-label="Show one severity">
                {perSev.map(({ sev, count }) => (
                  <button key={sev} type="button" className={shownSev && shownSev !== sev ? "off" : ""} style={tint(sev)} aria-pressed={shownSev === sev}
                    title={shownSev === sev ? "Show every severity" : `Show only ${sev}`} onClick={() => { select(null); setOnlySev(shownSev === sev ? null : sev); }}>{count} {sev}</button>
                ))}
              </div>
            )}
            {inside && (
              <div className="gm-step">
                <button type="button" className="b sm" onClick={() => setDive(null)}>← Whole universe</button>
                <span className="small wrap-anywhere">{inside.nodes[0].title}</span>
              </div>
            )}
          </div>
        )}
        {replaying && <ReplayBar times={times} time={time} onTime={setTime} onClose={() => { setReplaying(false); setTime(null); }} />}
        {tasks.length > 0 && (
          <ul className="gm-key" aria-label="Key">
            {key.map(([tone, name, sev]) => <li key={name}><i className={tone} style={sev && tint(sev)} aria-hidden="true" />{name}</li>)}
          </ul>
        )}
        {tasks.length === 0 && (
          <div className="empty-block gm-empty">
            <b>No campaign to map yet</b>
            <p className="muted small">
              The map draws itself from an autonomous task: its goals, each worker's intents,
              the facts they record and the vulnerabilities they find.
            </p>
            {props.onOpenAutonomous && (
              <button className="b" onClick={props.onOpenAutonomous}>Open Autonomous</button>
            )}
          </div>
        )}
        {detail && (
          <aside className="gm-info" aria-label="Selected node">
            <div className="gm-info-top">
              <h3>{detail.title}</h3>
              <button type="button" className="b sm" aria-label="Close" onClick={() => select(null)}>×</button>
            </div>
            <dl className="small">
              {detail.rows.map(([k, v], i) => (
                <div key={i}>
                  <dt className="muted">{k}</dt>
                  <dd>{v}</dd>
                </div>
              ))}
            </dl>
            {holds && selected && <button type="button" className="b sm" onClick={() => openNode(selected)}>Open on its own</button>}
            {way.length > 1 && (
              <section>
                <h4>Attack path</h4>
                <ol className="gm-way">
                  {way.map((n) => (
                    <li key={n.id}>{n.id === selected || n.tier === 0 ? n.title
                      : <button type="button" className="gm-link" onClick={() => select(n.id)}>{n.title}</button>}</li>
                  ))}
                </ol>
              </section>
            )}
            {shownFindings.map((f) => <Evidence key={f.id} finding={f} proofs={extra.proofs[f.id] ?? []} onRepeater={props.onSendToRepeater} />)}
            {assetURL && props.onSendToRepeater && (
              <button type="button" className="b sm" title="Opens it in the Repeater; nothing is sent until you press Send"
                onClick={() => props.onSendToRepeater?.({ method: "GET", url: assetURL, headers: [], name: bareHost(assetURL) })}>Open URL in Repeater</button>
            )}
            {related.length > 0 && (
              <>
                <h4>Connected ({related.length})</h4>
                {related.slice(0, 40).map((r, i) => (
                  <button key={i} type="button" className="gm-link" onClick={() => select(r.id)}>
                    <span className="muted">{r.says}</span> {r.title}
                  </button>
                ))}
                {related.length > 40 && <p className="muted small">and {related.length - 40} more</p>}
              </>
            )}
            {traces.length > 0 && (
              <>
                <h4>Traces ({traces.length})</h4>
                {traces.slice(0, 12).map((t) => (
                  <div key={t.id} className="mono small muted gm-trace">
                    #{t.step} [{t.kind}{t.tool ? ` · ${t.tool}` : ""}] {typeof t.payload === "string" ? t.payload : JSON.stringify(t.payload ?? "")}
                  </div>
                ))}
              </>
            )}
            <HintBox key={selected} taskId={taskId} about={about} running={running} />
          </aside>
        )}
      </div>
      {todolist}
      {corpusPanel}
    </>
  );
}
