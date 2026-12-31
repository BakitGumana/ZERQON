import type { SurfaceGraph, SurfaceNode } from "../api";

// The Surface workflow without any drawing: buildRun turns the recorded graph
// into rounds, traceBack follows the recorded links behind one card, and
// placeCards works out where the cards and lines go.

export type TestState = "waiting" | "running" | "done" | "failed" | "unfinished";
export type Test = { node: SurfaceNode; round: number; state: TestState; findings: SurfaceNode[] };
export type Round = {
  key: string; // stays the same while the run grows
  n: number;
  title: string;
  why: string;
  state: "waiting" | "running" | "done" | "stopped";
  plans: SurfaceNode[]; // the planner decisions that queued these tests
  goals: SurfaceNode[];
  steps: SurfaceNode[]; // other planner decisions made during the round
  tests: Test[];
};
export type Run = {
  rounds: Round[];
  tests: Test[];
  findings: SurfaceNode[]; // most serious first
  loose: SurfaceNode[]; // findings with no recorded test
  goals: SurfaceNode[];
  assets: SurfaceNode[];
  report?: SurfaceNode;
  status: string;
  ended: boolean;
  endReason: string;
  proofs: Map<string, SurfaceNode[]>; // by finding id
  assetsOf: Map<string, SurfaceNode[]>; // by finding or test id
  fed: Map<string, string[]>; // plan id -> findings in view when it was made
};

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const sevRank = (s?: string) => { const i = SEVERITIES.indexOf(s ?? ""); return i < 0 ? SEVERITIES.length : i; };

const ENDED = new Set(["done", "failed", "cancelled"]);

function testState(state: string | undefined, ended: boolean): TestState {
  if (state === "done") return "done";
  if (state === "failed" || state === "dead") return "failed";
  if (ended) return "unfinished";
  return state === "claimed" ? "running" : "waiting";
}

export function buildRun(g: SurfaceGraph): Run {
  const nodes = g.nodes ?? [];
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const status = g.task?.status ?? "";
  const ended = ENDED.has(status);
  const add = <V,>(m: Map<string, V[]>, k: string, v: V) => { const a = m.get(k); if (a) a.push(v); else m.set(k, [v]); };

  const planOf = new Map<string, SurfaceNode>();
  const goalOf = new Map<string, SurfaceNode>();
  const goalPlan = new Map<string, SurfaceNode>();
  const findingsOf = new Map<string, SurfaceNode[]>();
  const proofs = new Map<string, SurfaceNode[]>();
  const assetsOf = new Map<string, SurfaceNode[]>();
  const fed = new Map<string, string[]>();
  const linked = new Set<string>();
  for (const e of g.edges ?? []) {
    const a = byId.get(e.from);
    const b = byId.get(e.to);
    if (!a || !b) continue;
    if (e.kind === "spawns" && b.kind === "intent") {
      if (a.kind === "decision") planOf.set(b.id, a);
      if (a.kind === "goal") goalOf.set(b.id, a);
    } else if (e.kind === "spawns" && a.kind === "decision" && b.kind === "goal") goalPlan.set(b.id, a);
    else if (e.kind === "yields") { add(findingsOf, a.id, b); linked.add(b.id); }
    // a control exchange is the harmless baseline, not proof
    else if (e.kind === "evidenced_by") { if (!b.label.startsWith("control ")) add(proofs, a.id, b); }
    else if (e.kind === "found_on") add(assetsOf, a.id, b);
    else if (e.kind === "informed") add(fed, b.id, a.id);
  }

  const byTime = (a: SurfaceNode, b: SurfaceNode) => (a.created_at ?? "").localeCompare(b.created_at ?? "");
  const bySeverity = (a: SurfaceNode, b: SurfaceNode) => sevRank(a.severity) - sevRank(b.severity) || byTime(a, b);

  // The engine can plan again while earlier tests are still running. Tests
  // queued before any result of the round came back belong to the same round;
  // the first plan made after a result starts the next one.
  // Tests of one plan share a timestamp, so the plan's own order decides.
  const place = (n: SurfaceNode) => planOf.get(n.id)?.objectives?.indexOf(n.label) ?? -1;
  const rounds: Round[] = [];
  const tests: Test[] = [];
  for (const node of nodes.filter((n) => n.kind === "intent").sort((a, b) => byTime(a, b) || place(a) - place(b))) {
    const plan = planOf.get(node.id);
    const goal = goalOf.get(node.id);
    let r = rounds[rounds.length - 1];
    const samePlan = !!plan && !!r?.plans.includes(plan);
    const resultIsIn = r?.tests.some((t) => t.node.finished_at && node.created_at && t.node.finished_at <= node.created_at);
    if (!r || (!samePlan && resultIsIn)) {
      r = { key: node.id, n: rounds.length + 1, title: "", why: "", state: "done", plans: [], goals: [], steps: [], tests: [] };
      rounds.push(r);
    }
    if (plan && !r.plans.includes(plan)) r.plans.push(plan);
    if (goal && !r.goals.includes(goal)) r.goals.push(goal);
    const t: Test = { node, round: r.n, state: testState(node.state, ended), findings: (findingsOf.get(node.id) ?? []).sort(bySeverity) };
    r.tests.push(t);
    tests.push(t);
  }

  const queued = new Set(rounds.flatMap((r) => r.plans));
  const others = nodes.filter((n) => n.kind === "decision" && !queued.has(n)).sort(byTime);
  for (const d of others) {
    const r = rounds.filter((x) => (x.tests[0].node.created_at ?? "") <= (d.created_at ?? "")).pop() ?? rounds[0];
    r?.steps.push(d);
  }
  for (const r of rounds) {
    r.title = r.goals.length === 1 ? r.goals[0].label : r.goals.length > 1 ? `${r.goals.length} goals` : r.plans.length > 0 ? "Planned tests" : "Tests";
    r.why = r.plans.map((p) => p.reason).find(Boolean) ?? r.goals.map((x) => goalPlan.get(x.id)?.reason).find(Boolean) ?? "";
    r.state = r.tests.some((t) => t.state === "running") ? "running" : r.tests.some((t) => t.state === "waiting") ? "waiting" : r.tests.some((t) => t.state === "unfinished") ? "stopped" : "done";
  }

  const findings = nodes.filter((n) => n.kind === "finding").sort(bySeverity);
  return {
    rounds, tests, findings, status, ended, proofs, assetsOf, fed,
    loose: findings.filter((f) => !linked.has(f.id)),
    goals: nodes.filter((n) => n.kind === "goal"),
    assets: nodes.filter((n) => n.lane === "assets"),
    report: nodes.find((n) => n.kind === "report"),
    endReason: ended ? (others.filter((d) => d.action === "finish").pop()?.reason ?? "") : "",
  };
}

// One recorded step behind a card: the test, and the finding it produced.
export type Step = { test: Test; finding?: SurfaceNode };

// fedBy lists the findings that were new since the round before when this
// round was planned, newest first. A planner step that queued nothing (a wait,
// a look at the evidence) can come between; what it saw was in view here too.
export function fedBy(run: Run, r: Round): SurfaceNode[] {
  const planned = r.plans.map((p) => p.created_at ?? "").sort().pop() ?? "";
  const seen = [...r.plans, ...(run.rounds[r.n - 2]?.steps ?? []).filter((s) => planned && (s.created_at ?? "") <= planned)];
  const ids = new Set(seen.flatMap((p) => run.fed.get(p.id) ?? []));
  return run.findings.filter((f) => ids.has(f.id)).sort((a, b) => (b.created_at ?? "").localeCompare(a.created_at ?? ""));
}

// traceBack walks from a finding or a test to the earlier findings its plan
// had in view, oldest first. Only stored links are followed.
export function traceBack(run: Run, id: string): Step[] {
  const testOf = (findingId: string) => run.tests.find((t) => t.findings.some((f) => f.id === findingId));
  const steps: Step[] = [];
  let test = run.tests.find((t) => t.node.id === id) ?? testOf(id);
  let finding = run.findings.find((f) => f.id === id);
  while (test) {
    steps.unshift({ test, finding });
    const at = test;
    finding = fedBy(run, run.rounds[at.round - 1]).find((f) => (testOf(f.id)?.round ?? at.round) < at.round);
    test = finding && testOf(finding.id);
  }
  return steps;
}

// ---- placing ---------------------------------------------------------------

export type Dir = "down" | "across";
export type Mode = Dir | "phone";
export type Box = { id: string; w: number; h: number };
export type Link = { from: string; to: string; look?: "live" | "wait"; on?: boolean };
export type Placed = { w: number; h: number; at: Map<string, { x: number; y: number }>; lines: Array<{ key: string; d: string; look?: string; on?: boolean }> };

const GAP = 36; // between neighbouring cards; lines to a second row run in it
const STEP = 56; // between one stage and the next
const EDGE = 36;
const PER_ROW = 4;
type P = [number, number];

// a line through the points with soft corners
function path(points: P[]): string {
  const p = points.filter((q, i) => i === 0 || Math.abs(q[0] - points[i - 1][0]) + Math.abs(q[1] - points[i - 1][1]) > 0.5);
  let d = `M${p[0][0]} ${p[0][1]}`;
  for (let i = 1; i < p.length - 1; i++) {
    const [a, b, c] = [p[i - 1], p[i], p[i + 1]];
    const la = Math.hypot(a[0] - b[0], a[1] - b[1]);
    const lc = Math.hypot(c[0] - b[0], c[1] - b[1]);
    const r = Math.min(10, la / 2, lc / 2);
    d += `L${b[0] + ((a[0] - b[0]) / la) * r} ${b[1] + ((a[1] - b[1]) / la) * r}Q${b[0]} ${b[1]} ${b[0] + ((c[0] - b[0]) / lc) * r} ${b[1] + ((c[1] - b[1]) / lc) * r}`;
  }
  const end = p[p.length - 1];
  return `${d}L${end[0]} ${end[1]}`;
}

// placeCards takes the stages in order (start, plan, tests, plan, ...) and
// returns every card's place and every line. A stage wraps after four cards
// when drawn downward; lines then use the gaps, never crossing a card.
export function placeCards(stages: Box[][], links: Link[], mode: Mode): Placed {
  const at = new Map<string, { x: number; y: number }>();
  const box = new Map<string, Box & { stage: number; first: boolean; last: boolean }>();
  const top: number[] = [];
  const bottom: number[] = [];
  let w = 0;
  let h = 0;
  const cols = (s: Box[]) => (mode === "down" ? Math.min(PER_ROW, s.length) : 1);
  const wide = (s: Box[]) => cols(s) * ((s[0]?.w ?? 0) + GAP) - GAP;

  if (mode === "down") {
    w = Math.max(0, ...stages.map(wide)) + EDGE * 2;
    let y = EDGE;
    stages.forEach((s, i) => {
      const n = cols(s);
      const left = (w - wide(s)) / 2;
      top[i] = y;
      for (let k = 0; k < s.length; k += n) {
        const row = s.slice(k, k + n);
        row.forEach((b, c) => {
          at.set(b.id, { x: left + c * (b.w + GAP), y });
          box.set(b.id, { ...b, stage: i, first: k === 0, last: k + n >= s.length });
        });
        y += Math.max(...row.map((b) => b.h)) + GAP;
      }
      bottom[i] = y - GAP;
      y = bottom[i] + STEP;
    });
    h = y - STEP + EDGE;
  } else {
    // one column per stage across, or one single column on a phone
    const tall = (s: Box[]) => s.reduce((a, b) => a + b.h + 18, -18);
    h = mode === "phone" ? 0 : Math.max(0, ...stages.map(tall)) + EDGE * 2;
    let x = mode === "phone" ? 10 : EDGE;
    let y = 16;
    stages.forEach((s, i) => {
      if (mode === "across") y = (h - tall(s)) / 2;
      top[i] = x;
      for (const b of s) {
        // on a phone the tests sit a little to the right of the line
        at.set(b.id, { x: mode === "phone" && i % 2 === 0 && i > 0 && i < stages.length - 1 ? 36 : x, y });
        box.set(b.id, { ...b, stage: i, first: true, last: true });
        y += b.h + 18;
      }
      bottom[i] = x + (s[0]?.w ?? 0);
      if (mode === "across") x = bottom[i] + STEP;
    });
    w = mode === "phone" ? 0 : x - STEP + EDGE;
    if (mode === "phone") h = y;
  }

  const lines: Placed["lines"] = [];
  const push = (key: string, pts: P[], l?: Link) => lines.push({ key, d: path(pts), look: l?.look, on: l?.on });

  if (mode === "phone") {
    stages.forEach((s, i) => {
      const next = stages[i + 1];
      const a = s[0] && box.get(s[0].id);
      if (!a || !next?.[0]) return;
      if (i % 2 === 0 && i > 0) return; // tests hang off their plan's line
      const from = at.get(a.id)!.y + a.h;
      if (i === 0) { push("start", [[23, from], [23, at.get(next[0].id)!.y - 3]]); return; }
      for (const b of next) push(b.id, [[23, from], [23, at.get(b.id)!.y + 22], [at.get(b.id)!.x - 3, at.get(b.id)!.y + 22]], links.find((l) => l.to === b.id));
      const after = stages[i + 2]?.[0];
      if (after) push(`${a.id}-next`, [[23, from], [23, at.get(after.id)!.y - 3]]);
    });
    return { w, h, at, lines };
  }

  for (const l of links) {
    const a = box.get(l.from);
    const b = box.get(l.to);
    if (!a || !b) continue;
    const pa = at.get(l.from)!;
    const pb = at.get(l.to)!;
    const far = b.stage - a.stage > 1; // only drawn for a selected card
    const out = bottom[a.stage] + STEP / 2;
    const into = top[b.stage] - STEP / 2;
    let pts: P[];
    if (mode === "down") {
      const leave: P[] = a.last
        ? [[pa.x + a.w / 2, pa.y + a.h], [pa.x + a.w / 2, out]]
        : [[pa.x + a.w, pa.y + a.h / 2], [pa.x + a.w + 12, pa.y + a.h / 2], [pa.x + a.w + 12, out]];
      const enter: P[] = b.first
        ? [[pb.x + b.w / 2, into], [pb.x + b.w / 2, pb.y - 3]]
        : [[pb.x - 12, into], [pb.x - 12, pb.y + b.h / 2], [pb.x - 3, pb.y + b.h / 2]];
      pts = [...leave, ...(far ? [[12, out], [12, into]] as P[] : []), ...enter];
    } else {
      const ya = pa.y + a.h / 2;
      const yb = pb.y + b.h / 2;
      pts = [[pa.x + a.w, ya], [out, ya], ...(far ? [[out, 12], [into, 12]] as P[] : []), [into, yb], [pb.x - 3, yb]];
    }
    // drop points that lie on a straight run, so no corner is rounded there
    pts = pts.filter((q, i) => i === 0 || i === pts.length - 1 ||
      !((q[0] === pts[i - 1][0] && q[0] === pts[i + 1][0]) || (q[1] === pts[i - 1][1] && q[1] === pts[i + 1][1])));
    push(`${l.from}>${l.to}`, pts, l);
  }
  lines.sort((x, y) => Number(!!x.on) - Number(!!y.on)); // the lit path is drawn last, on top
  return { w, h, at, lines };
}
