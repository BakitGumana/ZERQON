import { Fragment, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, type SurfaceGraph, type SurfaceNode, type V2TaskLite } from "../api";
import { Menu, SidePanel, Tabs } from "../components/frame";
import { Icon } from "../components/nav/icons";
import type { IconName } from "../navigation/sidebar";
import { ReportDrawer } from "../components/report";
import { useErrorToast } from "../components/toast";
import { useKept } from "../hooks/useKept";
import { buildRun, fedBy, placeCards, sevRank, traceBack, type Dir, type Link, type Mode, type Placed, type Round, type Run, type Step, type Test, type TestState } from "./surfaceflow";

// Surface: one autonomous run drawn as a workflow of connected cards. Start,
// then a plan card, the tests it queued side by side, the next plan, and so
// on to the report. Findings sit inside the test that found them. Every lit
// line is a link the engine stored; nothing is inferred. AI text renders as
// plain text.

const SOURCE_LABELS: Record<string, string> = {
  tool: "tool fix",
  ai: "AI suggestion",
  catalog: "curated",
  generic: "general guidance",
};
const STATE: Record<TestState, { mark: string; word: string }> = {
  waiting: { mark: "…", word: "waiting" },
  running: { mark: "•", word: "running" },
  done: { mark: "✓", word: "done" },
  failed: { mark: "✕", word: "failed" },
  unfinished: { mark: "–", word: "not finished" },
};
const STATUS_WORD: Record<string, string> = {
  queued: "Queued", running: "Running", paused: "Paused", draining: "Finishing up", done: "Completed", failed: "Failed", cancelled: "Stopped",
};
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const PANEL_W = 520;

const count = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;
const oneLine = (s: string) => s.replace(/\s+/g, " ").trim();
const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
// "worker-2" is how the engine names the loop that ran a test
const workerName = (owner?: string) => (owner ? cap(owner.replace("-", " ")) : "Worker");
const when = (s?: string) => (s ? new Date(s).toLocaleString() : "");
const sevClass = (s?: string) => `sf-${SEVERITIES.includes(s ?? "") ? s : "info"}`;

function took(n: SurfaceNode): string {
  if (!n.started_at || !n.finished_at) return "";
  const s = Math.max(0, Math.round((Date.parse(n.finished_at) - Date.parse(n.started_at)) / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.round(s / 60);
  return m < 60 ? `${m}m` : `${Math.floor(m / 60)}h ${m % 60}m`;
}

// ---- cards -------------------------------------------------------------------

function FindingButton({ f, run, dim, selected, onSelect }: { f: SurfaceNode; run: Run; dim: boolean; selected: boolean; onSelect: (id: string) => void }) {
  return (
    <button type="button" className={`sf-f ${sevClass(f.severity)}${dim ? " dim" : ""}`} aria-pressed={selected}
      onClick={(e) => { e.stopPropagation(); onSelect(f.id); }}>
      <span className="sf-bar" aria-hidden="true" />
      <span>
        <span className="sf-ft">{oneLine(f.label)}</span>
        <small><b>{cap(f.severity || "info")}</b>{run.proofs.has(f.id) ? " · ✓ proof" : " · no proof"}</small>
      </span>
    </button>
  );
}

function Cap({ icon, title, sub }: { icon: IconName; title: string; sub: string }) {
  return (
    <div className="sf-cap">
      <span className="sf-ic" aria-hidden="true"><Icon name={icon} size={16} /></span>
      <span><b>{title}</b><small>{sub}</small></span>
    </div>
  );
}

type Card = { id: string; w: number; cls?: string; dim?: boolean; open?: string; body: ReactNode };

function endCard(run: Run): { icon: IconName; title: string; sub: string; cls: string } {
  if (!run.ended) {
    const busy = run.tests.filter((t) => t.state === "running" || t.state === "waiting").length;
    if (run.status === "paused") return { icon: "live", title: "Paused", sub: "Resume it on the Autonomous screen", cls: "ghost" };
    if (run.status === "draining") return { icon: "live", title: "Finishing up", sub: busy ? `Waits for ${count(busy, "test")}` : "Closing the run", cls: "ghost" };
    return { icon: "live", title: run.rounds.length ? "Next plan" : "First plan", sub: busy ? `Waits for ${count(busy, "test")}` : "The AI is planning", cls: "ghost" };
  }
  const written = run.report?.state === "written";
  const title = run.status === "done" ? (written ? "Report ready" : "Run completed") : run.status === "failed" ? "Run failed" : "Run stopped";
  return { icon: "export", title, sub: written ? "Open the report" : "Report not written yet", cls: run.status === "done" ? "" : "failed" };
}

// ---- the workflow --------------------------------------------------------------

function Workflow({ run, target, home, selected, onSelect, matches, folded, onFold, dir, setDir, follow, onMove, onReport }: {
  run: Run; target: string; home: string; selected: string; onSelect: (id: string) => void;
  matches: ((n: SurfaceNode) => boolean) | null;
  folded: Set<string>; onFold: (key: string) => void; dir: Dir; setDir: (d: Dir) => void;
  follow: boolean; onMove: () => void; onReport: () => void;
}) {
  const view = useRef<HTMLDivElement>(null);
  const inner = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ w: 0, h: 0 });
  const [zoom, setZoom] = useState(1);
  const [heights, setHeights] = useState<Record<string, number>>({});
  const phone = size.w > 0 && size.w < 620;
  const mode: Mode = phone ? "phone" : dir;
  const scale = phone ? 1 : zoom;

  const steps = useMemo(() => traceBack(run, selected), [run, selected]);

  const { stages, links, lit } = useMemo(() => {
    const cardOf = (t: Test) => { const r = run.rounds[t.round - 1]; return folded.has(r.key) ? `fold:${r.key}` : t.node.id; };
    const planOf = (r: Round) => `round:${r.key}`;
    const out: Card[][] = [[{ id: "start", w: 210, cls: "r-start", open: "start", body: <Cap icon="shield" title="Start" sub={target} /> }]];
    const ls: Link[] = [];
    const seen = (t: Test) => !matches || matches(t.node) || t.findings.some(matches);
    let last = ["start"];
    run.rounds.forEach((r, i) => {
      const isFolded = folded.has(r.key);
      out.push([{
        id: planOf(r), w: 300, cls: `plan r-plan ${r.state}`, open: planOf(r),
        body: (
          <>
            <div className="sf-plan">
              <span className="sf-ic" aria-hidden="true"><Icon name="brain" size={16} /></span>
              <span><small><span className="sf-who">Planner</span> · round {r.n} · {r.state}</small><b className="sf-2">{oneLine(r.title)}</b></span>
              <button type="button" className="sf-fold" aria-expanded={!isFolded} aria-label={`${isFolded ? "Open" : "Fold"} round ${r.n}`}
                title={isFolded ? "Show its tests" : "Fold its tests into one card"} onClick={(e) => { e.stopPropagation(); onFold(r.key); }}>
                {isFolded ? "▸" : "▾"}
              </button>
            </div>
            {r.why && <p className="sf-why sf-3">{oneLine(r.why)}</p>}
          </>
        ),
      }]);
      last.forEach((from) => ls.push({ from, to: planOf(r) }));
      const next = run.rounds[i + 1];
      if (isFolded) {
        const fs = r.tests.flatMap((t) => t.findings);
        const bad = r.tests.filter((t) => t.state === "failed").length;
        out.push([{
          id: `fold:${r.key}`, w: 250, cls: "r-work", dim: !r.tests.some(seen),
          body: (
            <>
              <div className="sf-who">Workers</div>
              <div className="sf-t"><b>{count(r.tests.length, "test")}{bad > 0 && ` · ${bad} failed`}</b></div>
              {fs.length === 0 && <p>No findings</p>}
              {fs.map((f) => <FindingButton key={f.id} f={f} run={run} dim={!!matches && !matches(f)} selected={selected === f.id} onSelect={onSelect} />)}
            </>
          ),
        }]);
        ls.push({ from: planOf(r), to: `fold:${r.key}`, look: r.state === "running" ? "live" : undefined });
        last = [`fold:${r.key}`];
        return;
      }
      out.push(r.tests.map((t) => ({
        id: t.node.id, w: 226, cls: `r-work ${t.state}`, open: t.node.id, dim: !seen(t),
        body: (
          <>
            <div className="sf-who">{workerName(t.node.owner)}</div>
            <div className="sf-t">
              <span className="sf-mk" role="img" aria-label={STATE[t.state].word}>{STATE[t.state].mark}</span>
              <b className="sf-3">{oneLine(t.node.label)}</b>
              <i>{t.state === "done" || t.state === "failed" ? took(t.node) : STATE[t.state].word}</i>
            </div>
            {t.findings.length === 0 && (t.state === "done" || t.state === "failed") && <p>{t.state === "done" ? "No findings" : "Failed, no findings"}</p>}
            {t.findings.map((f) => <FindingButton key={f.id} f={f} run={run} dim={!!matches && !matches(f)} selected={selected === f.id} onSelect={onSelect} />)}
          </>
        ),
      })));
      r.tests.forEach((t) => ls.push({ from: planOf(r), to: t.node.id, look: t.state === "running" ? "live" : undefined }));
      // a test still running when the next plan was made did not lead to it
      const nextAt = next?.tests[0].node.created_at;
      const before = r.tests.filter((t) => !nextAt || (t.node.finished_at && t.node.finished_at <= nextAt));
      last = (before.length ? before : r.tests).map((t) => t.node.id);
    });
    const end = endCard(run);
    out.push([{ id: "end", w: 250, cls: `${run.ended ? "r-report" : "r-plan"} ${end.cls}`, open: run.ended ? "end" : undefined, body: <Cap icon={end.icon} title={end.title} sub={end.sub} /> }]);
    last.forEach((from) => ls.push({ from, to: "end", look: run.ended ? undefined : "wait" }));

    // light the recorded path behind the selected card
    const on = new Set<string>();
    const light = (from: string, to: string) => {
      const l = ls.find((x) => x.from === from && x.to === to);
      if (l) l.on = true; else ls.push({ from, to, on: true });
    };
    steps.forEach((s, i) => {
      const plan = planOf(run.rounds[s.test.round - 1]);
      on.add(plan).add(cardOf(s.test));
      light(plan, cardOf(s.test));
      if (i > 0) light(cardOf(steps[i - 1].test), plan);
      else if (s.test.round === 1) { on.add("start"); light("start", plan); }
    });
    return { stages: out, links: ls, lit: on };
  }, [run, target, folded, matches, selected, steps, onFold, onSelect]);

  // Card heights depend on their text, so they are measured, then placed.
  const ids = stages.flat().map((c) => c.id).join("|");
  useLayoutEffect(() => {
    const box = view.current;
    const host = inner.current;
    if (!box || !host) return;
    const measure = () => {
      setSize((s) => (s.w === box.clientWidth && s.h === box.clientHeight ? s : { w: box.clientWidth, h: box.clientHeight }));
      const now: Record<string, number> = {};
      host.querySelectorAll<HTMLElement>("[data-card]").forEach((e) => { now[e.dataset.card!] = e.offsetHeight; });
      setHeights((old) => (Object.keys(now).length === Object.keys(old).length && Object.keys(now).every((k) => now[k] === old[k]) ? old : now));
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(box);
    host.querySelectorAll("[data-card]").forEach((e) => ro.observe(e));
    return () => ro.disconnect();
  }, [ids, phone]);

  const ready = size.w > 0 && stages.every((s) => s.every((c) => heights[c.id]));
  const placed: Placed = useMemo(
    () => placeCards(stages.map((s) => s.map((c) => ({ id: c.id, w: c.w, h: heights[c.id] ?? 0 }))), links, mode),
    [stages, links, heights, mode],
  );
  const width = phone ? size.w : placed.w;
  const offX = Math.max(0, (size.w - width * scale) / 2);
  const offY = mode === "across" ? Math.max(0, (size.h - placed.h * scale) / 2) : 0;

  // reveal scrolls only as far as needed to bring a card into view
  const reveal = useCallback((id: string) => {
    const c = view.current;
    const e = inner.current?.querySelector<HTMLElement>(`[data-card="${CSS.escape(id)}"]`);
    if (!c || !e) return;
    const v = c.getBoundingClientRect();
    const r = e.getBoundingClientRect();
    const right = Math.min(v.right, document.querySelector(".drawer.over") && window.innerWidth > 900 ? window.innerWidth - PANEL_W : Infinity);
    if (r.right > right - 20) c.scrollLeft += r.right - right + 20;
    if (r.left < v.left + 20 || r.width > right - v.left) c.scrollLeft -= v.left + 20 - r.left;
    if (r.bottom > v.bottom - 60) c.scrollTop += r.bottom - v.bottom + 60;
    if (r.top < v.top + 20 || r.height > v.height) c.scrollTop -= v.top + 20 - r.top;
  }, []);

  const newest = run.rounds[run.rounds.length - 1];
  const toNow = useCallback(() => { reveal("end"); if (newest) reveal(`round:${newest.key}`); }, [reveal, newest]);

  // A run opens at its start, or at the current round while it is going.
  const shown = useRef("");
  const layoutKey = `${ids}|${placed.h}|${placed.w}`;
  useLayoutEffect(() => {
    if (!ready) return;
    const c = view.current!;
    const key = `${home}|${mode}`;
    if (shown.current !== key) {
      shown.current = key;
      c.scrollTop = 0;
      c.scrollLeft = mode === "down" ? Math.max(0, (placed.w * scale - size.w) / 2) : 0;
      if (!run.ended) toNow();
    } else if (follow && !run.ended && !selected) toNow();
    // only a changed picture may move the view, never a click or a filter
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ready, layoutKey, home, mode, follow]);

  // a picked card that the details panel would cover slides into view
  useLayoutEffect(() => {
    if (!selected || !ready) return;
    const t = steps[steps.length - 1]?.test;
    const r = t && run.rounds[t.round - 1];
    reveal(r ? (folded.has(r.key) ? `fold:${r.key}` : t.node.id) : selected);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected]);

  // Zooming keeps one point of the picture still: the one under the pointer,
  // or the middle of the view for the buttons. `drawn` is what is on screen,
  // `goal` the zoom already asked for, as the wheel can outrun the drawing.
  const drawn = useRef({ scale, offX, offY });
  const goal = useRef(zoom);
  const hold = useRef<{ x: number; y: number; cx: number; cy: number } | null>(null);
  useLayoutEffect(() => {
    drawn.current = { scale, offX, offY };
    const c = view.current;
    const h = hold.current;
    if (!c || !h) return;
    hold.current = null;
    c.scrollLeft = h.x * scale + offX - h.cx;
    c.scrollTop = h.y * scale + offY - h.cy;
  }, [scale, offX, offY]);
  const zoomTo = useCallback((z: number, at?: { clientX: number; clientY: number }) => {
    const c = view.current;
    const next = Math.min(1.5, Math.max(0.2, z));
    if (!c || next === goal.current) return;
    const v = c.getBoundingClientRect();
    const cx = at ? at.clientX - v.left : c.clientWidth / 2;
    const cy = at ? at.clientY - v.top : c.clientHeight / 2;
    const d = drawn.current;
    hold.current = { x: (c.scrollLeft + cx - d.offX) / d.scale, y: (c.scrollTop + cy - d.offY) / d.scale, cx, cy };
    goal.current = next;
    setZoom(next);
  }, []);
  const zoomRef = useRef({ zoomTo, phone, onMove });
  useEffect(() => { zoomRef.current = { zoomTo, phone, onMove }; });
  useEffect(() => {
    const c = view.current;
    if (!c) return;
    const onWheel = (e: WheelEvent) => {
      const z = zoomRef.current;
      z.onMove();
      // Shift or a sideways swipe still scrolls; dragging moves the picture.
      if (z.phone || e.shiftKey || Math.abs(e.deltaX) > Math.abs(e.deltaY)) return;
      e.preventDefault(); // otherwise the page scrolls or zooms as well
      const px = e.deltaY * (e.deltaMode === 1 ? 33 : e.deltaMode === 2 ? 400 : 1);
      const step = Math.min(120, Math.max(-120, px)) * (e.ctrlKey && Math.abs(px) < 50 ? 5 : 1); // a pinch sends small steps
      z.zoomTo(goal.current * Math.exp(-step / 1000), e);
    };
    c.addEventListener("wheel", onWheel, { passive: false });
    return () => c.removeEventListener("wheel", onWheel);
  }, []);

  const grab = useRef<{ x: number; y: number; left: number; top: number } | null>(null);
  const [dragging, setDragging] = useState(false);
  const drop = () => { grab.current = null; setDragging(false); };

  const roomForPanel = selected && !phone ? offX + PANEL_W : 0;
  const pick = (c: Card) => { if (c.open === "end") onReport(); else if (c.open) onSelect(c.open); };
  return (
    <div className="sf-wrap">
      <div ref={view} className={`sf-view${dragging ? " drag" : ""}`} tabIndex={0} role="region" aria-label="Workflow of this run"
        onPointerDown={(e) => {
          onMove();
          const c = e.currentTarget;
          const r = c.getBoundingClientRect();
          if (e.pointerType !== "mouse" || e.button !== 0 || (e.target as HTMLElement).closest("[data-card]")) return;
          if (e.clientX > r.left + c.clientWidth || e.clientY > r.top + c.clientHeight) return; // its scrollbar
          grab.current = { x: e.clientX, y: e.clientY, left: c.scrollLeft, top: c.scrollTop };
          c.setPointerCapture(e.pointerId);
          setDragging(true);
        }}
        onPointerMove={(e) => {
          const g = grab.current;
          if (!g) return;
          e.currentTarget.scrollLeft = g.left + g.x - e.clientX;
          e.currentTarget.scrollTop = g.top + g.y - e.clientY;
        }}
        onPointerUp={drop} onPointerCancel={drop}
        onKeyDown={(e) => { if (/^(Arrow|Page|Home|End)/.test(e.key)) onMove(); }}>
        <div style={{ width: width * scale + roomForPanel, height: placed.h * scale }}>
          <div ref={inner} className={`sf-in${lit.size ? " traced" : ""}`} style={{ transform: `translate(${offX}px, ${offY}px) scale(${scale})`, visibility: ready ? undefined : "hidden" }}>
            <svg className="sf-lines" width="1" height="1" aria-hidden="true">
              <defs>
                {["", "-on"].map((k) => (
                  <marker key={k} id={`sf-arrow${k}`} markerUnits="userSpaceOnUse" markerWidth="10" markerHeight="10" refX="7" refY="5" orient="auto"><path d="M1 1L8 5L1 9z" /></marker>
                ))}
              </defs>
              {placed.lines.map((l) => (
                <path key={l.key} className={`${l.look ?? ""}${l.on ? " on" : ""}`} d={l.d} markerEnd={`url(#sf-arrow${l.on ? "-on" : ""})`} />
              ))}
            </svg>
            {stages.flatMap((s, i) => s.map((c) => {
              const p = placed.at.get(c.id);
              const indent = i % 2 === 0 && i > 0 && i < stages.length - 1 ? 50 : 24;
              return (
                <div key={c.id} data-card={c.id} className={`sf-card ${c.cls ?? ""}${lit.has(c.id) ? " on" : ""}${selected === c.id ? " picked" : ""}${c.dim ? " dim" : ""}${c.open ? " opens" : ""}`}
                  style={{ width: phone ? size.w - indent : c.w, left: p?.x, top: p?.y }}
                  role={c.open ? "button" : undefined} tabIndex={c.open ? 0 : undefined}
                  onClick={() => pick(c)}
                  onKeyDown={(e) => { if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); pick(c); } }}>
                  {c.body}
                </div>
              );
            }))}
          </div>
        </div>
      </div>
      {!phone && (
        <div className="sf-tools" role="group" aria-label="View" title="Scroll to zoom, drag to move">
          <button type="button" className={`b sm${dir === "down" ? " active" : ""}`} aria-pressed={dir === "down"} onClick={() => setDir("down")}>Down</button>
          <button type="button" className={`b sm${dir === "across" ? " active" : ""}`} aria-pressed={dir === "across"} onClick={() => setDir("across")}>Across</button>
          <button type="button" className="b sm" aria-label="Zoom out" onClick={() => { onMove(); zoomTo(zoom - 0.1); }}>−</button>
          <button type="button" className="b sm" aria-label="Zoom in" onClick={() => { onMove(); zoomTo(zoom + 0.1); }}>+</button>
          <button type="button" className="b sm" title="Show the whole run" onClick={() => { onMove(); zoomTo(Math.min(1, size.w / placed.w, size.h / placed.h)); }}>Fit</button>
          <button type="button" className="b sm sf-pct" title="Back to full size" onClick={() => { onMove(); zoomTo(1); }}>{Math.round(zoom * 100)}%</button>
        </div>
      )}
    </div>
  );
}

// ---- details -------------------------------------------------------------------

function Trail({ steps }: { steps: Step[] }) {
  if (steps.length === 0) return <p className="muted small">No test was recorded for this finding.</p>;
  return (
    <>
      <ol className="sf-trail">
        {steps.map((s, i) => (
          <li key={s.test.node.id}>
            <b>Round {s.test.round}</b> {oneLine(s.test.node.label)}
            {i < steps.length - 1 && s.finding && <span className="muted"> found “{oneLine(s.finding.label)}”, which was in view when round {steps[i + 1].test.round} was planned</span>}
          </li>
        ))}
      </ol>
      {steps[0].test.round > 1 && <p className="muted small">No link to a round before this was recorded.</p>}
    </>
  );
}

function Details({ id, run, graph, onSelect, onClose }: { id: string; run: Run; graph: SurfaceGraph; onSelect: (id: string) => void; onClose: () => void }) {
  const steps = traceBack(run, id);
  const names = (list: SurfaceNode[]) => <ul className="sf-list">{list.map((n) => <li key={n.id} className="wrap-anywhere">{oneLine(n.label)}</li>)}</ul>;

  const f = run.findings.find((x) => x.id === id);
  if (f) {
    const proofs = run.proofs.get(f.id) ?? [];
    return (
      <SidePanel title={oneLine(f.label)} onClose={onClose}
        sub={<><b className={`sf-sev ${sevClass(f.severity)}`}>{cap(f.severity || "info")}</b>{f.verdict && <span className="chip">{f.verdict}</span>}{f.status && f.status !== "open" && <span className="chip">{f.status}</span>}</>}>
        <div className="sf-details">
          <h4>How it got there</h4>
          <Trail steps={steps} />
          {f.refs?.url && <><h4>Where</h4><p className="mono wrap-anywhere">{f.refs.url}</p></>}
          {f.detail && <><h4>What was found</h4><p className="pre">{f.detail}</p></>}
          <h4>How to fix it <span className="chip">{SOURCE_LABELS[f.remediation_source ?? ""] ?? f.remediation_source}</span>
            <button type="button" className="b sm" onClick={() => void navigator.clipboard?.writeText(f.remediation ?? "")}>Copy</button></h4>
          <p className="pre">{f.remediation}</p>
          <h4>Proof</h4>
          {proofs.length === 0 && <p className="muted">No proof is saved for this finding. Treat it as unconfirmed.</p>}
          {proofs.map((p) => (
            <Fragment key={p.id}>
              <p className="small">Traffic exchange <span className="mono wrap-anywhere">{p.refs?.traffic_id}</span>{p.verify_status && ` · ${p.verify_status}`}</p>
              {p.quote && <pre className="evpre">{p.quote}</pre>}
            </Fragment>
          ))}
          <p className="muted small">{f.module && <>Reported by <span className="mono">{f.module}</span>. </>}{f.created_at && `Found ${when(f.created_at)}.`}</p>
        </div>
      </SidePanel>
    );
  }

  const t = run.tests.find((x) => x.node.id === id);
  if (t) {
    const assets = run.assetsOf.get(id) ?? [];
    return (
      <SidePanel title={oneLine(t.node.label)} onClose={onClose}
        sub={<><span className="chip">{STATE[t.state].word}</span>{took(t.node) && <span className="chip">{took(t.node)}</span>}{t.node.owner && <span className="chip mono">{t.node.owner}</span>}</>}>
        <div className="sf-details">
          {t.node.detail && <><h4>Approach</h4><p className="pre">{t.node.detail}</p></>}
          <h4>Findings</h4>
          {t.findings.length === 0 ? <p className="muted">None{t.state === "running" || t.state === "waiting" ? " so far" : ""}.</p>
            : t.findings.map((x) => <FindingButton key={x.id} f={x} run={run} dim={false} selected={false} onSelect={onSelect} />)}
          <h4>How it got there</h4>
          <Trail steps={steps} />
          {assets.length > 0 && <><h4>What it tested</h4>{names(assets)}</>}
          <p className="muted small">{[t.node.created_at && `Queued ${when(t.node.created_at)}`, t.node.started_at && `started ${when(t.node.started_at)}`, t.node.finished_at && `finished ${when(t.node.finished_at)}`].filter(Boolean).join(" · ")}</p>
        </div>
      </SidePanel>
    );
  }

  const r = run.rounds.find((x) => `round:${x.key}` === id);
  if (r) {
    const news = fedBy(run, r);
    return (
      <SidePanel title={`Round ${r.n}: ${oneLine(r.title)}`} onClose={onClose} sub={<span className="chip">{r.state}</span>}>
        <div className="sf-details">
          <h4>Why</h4>
          {r.plans.length === 0 && <p className="muted">No planner decision is linked to these tests.</p>}
          {r.plans.map((p) => (
            <Fragment key={p.id}>
              <p className="pre">{p.reason || "The planner gave no reason."}</p>
              {p.hint && <p className="pre muted">Hint: {p.hint}</p>}
              <p className="muted small">{when(p.created_at)}</p>
            </Fragment>
          ))}
          {news.length > 0 && <><h4>New results it was planned with</h4>{news.map((x) => <FindingButton key={x.id} f={x} run={run} dim={false} selected={false} onSelect={onSelect} />)}</>}
          {r.goals.length > 0 && <><h4>{r.goals.length === 1 ? "Goal" : "Goals"}</h4>{r.goals.map((g) => <Fragment key={g.id}><p><b>{oneLine(g.label)}</b></p>{g.detail && <p className="pre muted">{g.detail}</p>}</Fragment>)}</>}
          <h4>{cap(count(r.tests.length, "test"))}</h4>
          {names(r.tests.map((x) => x.node))}
          {r.steps.length > 0 && (
            <details><summary>{count(r.steps.length, "other planner step")}</summary>
              <ul className="sf-list">{r.steps.map((s) => <li key={s.id} className="wrap-anywhere"><b>{(s.action ?? s.label).replaceAll("_", " ")}</b> {s.reason ?? s.hint ?? ""} <span className="muted small">{when(s.created_at)}</span></li>)}</ul>
            </details>
          )}
        </div>
      </SidePanel>
    );
  }

  if (id !== "start") return null;
  return (
    <SidePanel title={graph.task?.target ?? "This run"} onClose={onClose} sub={<span className="chip">{graph.task?.mode}</span>}>
      <div className="sf-details">
        {graph.task?.goal && <><h4>Goal</h4><p className="pre">{graph.task.goal}</p></>}
        {run.goals.length > 0 && <><h4>Goals on the list</h4><ul className="sf-list">{run.goals.map((g) => <li key={g.id} className="wrap-anywhere">{oneLine(g.label)} {g.state && <span className="muted">({g.state})</span>}</li>)}</ul></>}
        <h4>Targets reached</h4>
        {run.assets.length === 0 ? <p className="muted">None recorded yet.</p> : names(run.assets)}
      </div>
    </SidePanel>
  );
}

// ---- screen --------------------------------------------------------------------

type View = "flow" | "table";

export function SurfaceScreen() {
  const [tasks, setTasks] = useState<V2TaskLite[] | null>(null);
  const [picked, setPicked] = useKept("surface.taskId", "");
  // The kept pick outlives the screen, so its run may have been deleted since:
  // only a run the server still lists is ever requested.
  const taskId = tasks?.some((t) => t.id === picked) ? picked : "";
  const [view, setView] = useKept<View>("surface.view", "flow");
  const [dir, setDir] = useKept<Dir>("surface.dir", "down");
  const [graph, setGraph] = useState<SurfaceGraph | null>(null);
  const [selected, setSelected] = useState("");
  const [error, setError] = useState("");
  useErrorToast(error);
  const [unavailable, setUnavailable] = useState(false);
  const [follow, setFollow] = useState(true);
  const [folded, setFolded] = useState<Set<string>>(new Set());
  const [q, setQ] = useState("");
  const [sev, setSev] = useState("");
  const [reportOpen, setReportOpen] = useState(false);

  const fail = useCallback((e: unknown) => {
    if (String(e).includes("503")) setUnavailable(true);
    else setError(String(e).replace(/^(Error: )?\d+: /, ""));
  }, []);

  const loadTasks = useCallback(async () => {
    try {
      const ts = await api.v2Tasks();
      setTasks(ts);
      setPicked((cur) => (ts.some((t) => t.id === cur) ? cur : ts[0]?.id ?? ""));
    } catch (e) { fail(e); }
  }, [fail, setPicked]);
  useEffect(() => { void loadTasks(); }, [loadTasks]);

  // An unchanged poll skips the update, so nothing on the canvas is redrawn
  // while the run idles. A late answer for a run that is no longer open is
  // dropped.
  const signature = useRef("");
  const wanted = useRef("");
  const load = useCallback(async (id: string) => {
    if (!id) return;
    try {
      const g = await api.taskSurface(id);
      if (wanted.current !== id) return;
      const sig = JSON.stringify([g.task?.status, g.nodes, g.edges]);
      setError("");
      if (sig === signature.current) return;
      signature.current = sig;
      setGraph(g);
    } catch (e) { if (wanted.current === id) fail(e); }
  }, [fail]);

  useEffect(() => {
    wanted.current = taskId;
    signature.current = "";
    setSelected("");
    setFolded(new Set());
    setFollow(true);
    setGraph(null);
    void load(taskId);
  }, [taskId, load]);

  const run = useMemo(() => (graph ? buildRun(graph) : null), [graph]);
  const going = !!run && !run.ended;
  useEffect(() => {
    if (!going || !taskId) return;
    const t = setInterval(() => void load(taskId), 5000);
    return () => clearInterval(t);
  }, [going, taskId, load]);

  const matches = useMemo(() => {
    const words = q.trim().toLowerCase();
    if (!words && !sev) return null;
    return (n: SurfaceNode) => (!sev || n.severity === sev) && (!words || `${n.label} ${n.refs?.url ?? ""}`.toLowerCase().includes(words));
  }, [q, sev]);
  const foldRound = useCallback((key: string) => setFolded((old) => { const s = new Set(old); if (!s.delete(key)) s.add(key); return s; }), []);
  const select = useCallback((id: string) => setSelected((cur) => (cur === id ? "" : id)), []);
  const stopFollowing = useCallback(() => setFollow(false), []);

  if (unavailable) {
    return (
      <div className="panel">
        <p><b>The Surface needs the v2 engine (PostgreSQL).</b></p>
        <p className="muted small">Start the console with <span className="mono">ZERQON_DB=postgres</span>; the double-click launcher does this automatically.</p>
      </div>
    );
  }

  const status = graph?.task?.status ?? "";
  const started = tasks?.find((t) => t.id === taskId)?.created_at;
  const rows = run ? run.findings.filter((f) => !matches || matches(f)) : [];
  const proven = run ? run.findings.filter((f) => run.proofs.has(f.id)).length : 0;
  const bad = run ? run.tests.filter((t) => t.state === "failed").length : 0;
  const busy = run ? run.tests.filter((t) => t.state === "running").length : 0;
  const bySev = run ? SEVERITIES.map((s) => [s, run.findings.filter((f) => sevRank(f.severity) === sevRank(s)).length] as const).filter(([, n]) => n > 0) : [];

  return (
    <div className="surface-host scr">
      <header className="scr-head">
        <h2>Surface</h2>
        {graph?.task && (
          <span className={`sf-status ${status}`}><span className="sf-dot" aria-hidden="true" />{STATUS_WORD[status] ?? status}
            {started && <span className="muted"> · started {when(started)}</span>}</span>
        )}
        <div className="end">
          <button type="button" className={`b${run?.ended ? " main" : ""}`} disabled={!taskId} onClick={() => { setSelected(""); setReportOpen(true); }}>Report</button>
          <Menu about="this run" items={[
            { label: "Fold all rounds", disabled: !run?.rounds.length, onPick: () => setFolded(new Set(run?.rounds.map((r) => r.key))) },
            { label: "Open all rounds", disabled: folded.size === 0, onPick: () => setFolded(new Set()) },
            { label: "Refresh", onPick: () => { void loadTasks(); void load(taskId); } },
          ]} />
        </div>
      </header>

      {tasks === null && !error && <p className="muted small">Loading…</p>}
      {tasks?.length === 0 && (
        <div className="panel"><p className="none">No runs yet. Start one on the Autonomous screen and its workflow appears here.</p></div>
      )}

      {tasks !== null && tasks.length > 0 && (
        <div className="scr-filter picks">
          <select aria-label="Run" value={taskId} onChange={(e) => setPicked(e.target.value)}>
            {tasks.map((t) => <option key={t.id} value={t.id}>{t.target} · {when(t.created_at) || t.id.slice(0, 8)}{t.status ? ` · ${t.status}` : ""}</option>)}
          </select>
          <input type="search" aria-label="Search tests and findings" placeholder="Search tests and findings" value={q} onChange={(e) => setQ(e.target.value)} />
          <select aria-label="Severity" value={sev} onChange={(e) => setSev(e.target.value)}>
            <option value="">All severities</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{cap(s)}</option>)}
          </select>
          {going && view === "flow" && (
            <label className="sf-follow" title="Keeps the current round in view. Moving around the workflow turns it off.">
              <input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} /> Follow live
            </label>
          )}
          <Tabs<View> label="View" active={view} onPick={(v) => { setSelected(""); setView(v); }} tabs={[{ key: "flow", label: "Workflow" }, { key: "table", label: "Table" }]} />
        </div>
      )}

      {error && !graph && <p className="chip err sf-error">{error}</p>}

      {run && graph && (
        <div className="sf-sum">
          <strong>{run.findings.length ? count(run.findings.length, "finding") : going ? "No findings yet" : "No findings"}</strong>
          <span className="sf-sevs">
            {bySev.map(([s, n]) => <b key={s} className={`sf-sev ${sevClass(s)}`}>{n} {s}</b>)}
            {run.findings.length > 0 && <span className="muted">{proven} with proof{proven < run.findings.length && ` · ${run.findings.length - proven} without`}</span>}
            {run.endReason && <span className="muted sf-why1" title={run.endReason}>Ended: {oneLine(run.endReason)}</span>}
          </span>
          <span className="sf-right">
            {going && busy > 0 ? <b>Round {run.rounds.length}: {count(busy, "test")} running</b> : `${count(run.rounds.length, "round")} · ${count(run.tests.length, "test")}`}
            {bad > 0 && ` · ${bad} failed`}
          </span>
        </div>
      )}

      {run && graph && view === "flow" && (
        <>
          <Workflow run={run} target={graph.task?.target ?? ""} home={taskId} selected={selected} onSelect={select} matches={matches}
            folded={folded} onFold={foldRound} dir={dir} setDir={setDir} follow={follow} onMove={stopFollowing}
            onReport={() => { setSelected(""); setReportOpen(true); }} />
          {run.loose.length > 0 && (
            <div className="sf-loose"><b>{count(run.loose.length, "finding")} not linked to a test</b>
              {run.loose.map((f) => <FindingButton key={f.id} f={f} run={run} dim={!!matches && !matches(f)} selected={selected === f.id} onSelect={select} />)}</div>
          )}
        </>
      )}

      {run && view === "table" && (
        <div className="card scr-table sf-table">
          {rows.length === 0 ? <p className="none">{run.findings.length ? "No findings match the filter." : "No findings."}</p> : (
            <table>
              <thead><tr><th>Severity</th><th>Finding</th><th>Round</th><th>Proof</th></tr></thead>
              <tbody>
                {rows.map((f) => {
                  const t = run.tests.find((x) => x.findings.includes(f));
                  return (
                    <tr key={f.id} tabIndex={0} className={`clickable${selected === f.id ? " sel" : ""}`} onClick={() => select(f.id)}
                      onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); select(f.id); } }}>
                      <td><b className={`sf-sev ${sevClass(f.severity)}`}>{cap(f.severity || "info")}</b></td>
                      <td className="wrap-anywhere">{oneLine(f.label)}</td>
                      <td>{t ? `Round ${t.round}` : <span className="muted">not recorded</span>}</td>
                      <td>{run.proofs.has(f.id) ? "✓ proof" : <span className="muted">no proof</span>}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      )}

      {reportOpen && taskId && (
        <ReportDrawer scanId={taskId} title={`Surface report - ${graph?.task?.target ?? taskId.slice(0, 8)}`} onClose={() => setReportOpen(false)} />
      )}
      {selected && run && graph && <Details id={selected} run={run} graph={graph} onSelect={select} onClose={() => setSelected("")} />}
    </div>
  );
}
