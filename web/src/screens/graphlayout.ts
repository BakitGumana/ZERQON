// Layout for the exploration and coverage map, a small universe: the target is
// its sun, one star system per goal (or per host) around it at its own depth,
// and everything found under that goal close to the node it came from. Pure and
// deterministic - the same data always lands in the same place, so a live poll
// never shuffles the picture.

// What happened to a node, which decides how it is drawn:
// done = covered, live = under way, open = not reached yet, out = dropped or
// out of scope, hit = confirmed vulnerability, maybe = one not confirmed yet.
export type Tone = "done" | "live" | "open" | "out" | "hit" | "maybe";

// Worst first. A vulnerability takes its colour from this and from nothing
// else, so it stands out even where the work around it has not started.
export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];
export const isFlaw = (n: MapNode | null | undefined) => n?.tone === "hit" || n?.tone === "maybe";
export const rankOf = (n: MapNode | null | undefined) => SEVERITIES.indexOf(n?.sev ?? "info");

export type MapNode = {
  id: string;
  title: string;
  tone: Tone;
  hub?: boolean; // always heads its own cluster
  find?: string; // more text a search should match
  sev?: Severity; // of the vulnerability, or the worst one found here
  boost?: number; // star size, 1 = normal: how severe a vulnerability is
  probe?: boolean; // something a worker runs
  working?: boolean; // ... and is running right now
  log?: Array<[number, Tone]>; // when it appeared and changed, oldest first
};
export type MapLink = { src: string; dst: string; kind: string };

// tier 0 = the target, 1 = cluster head, 2 = has children, 3 = leaf
export type Placed = { id: string; node: MapNode | null; title: string; tier: 0 | 1 | 2 | 3; x: number; y: number; z: number;
  up: number; // index of the node it hangs from, -1 for the target
  group: number; // cluster, 0 for the target alone
  gone?: boolean; // not there yet at the moment being replayed
};
export type MapLayout = {
  nodes: Placed[];
  // tree lines join a node to the one it hangs from; the rest are extra relations
  lines: Array<{ from: number; to: number; tree: boolean; hit: boolean; sev?: Severity }>;
  radius: number; // of the universe; x runs right, y down, z towards the viewer
};

export const CENTER_ID = "@target";

// star = its radius; h = the height a star and its name take together
export const TIERS = [
  { font: 21, h: 62, pad: 12, chars: 34, star: 11 },
  { font: 15, h: 46, pad: 8, chars: 28, star: 5.2 },
  { font: 12, h: 34, pad: 6, chars: 30, star: 3.4 },
  { font: 12, h: 32, pad: 6, chars: 30, star: 2.4 },
] as const;

const GOLDEN = Math.PI * (3 - Math.sqrt(5));
const LABELLED_PER_CLUSTER = 14; // further leaves get room for a mark, not a name
const LOOSE_PER_GROUP = 24; // nodes straight under the target share small groups
const MIN_RADIUS = 360;
const FLATTEN = 0.58; // wider than high, like a galaxy and like the screen
// Where the first clusters go, so a small map shows itself without turning it.
const FIRST_SPOTS: Spot[] = [[-52, 30], [50, -24], [-46, -34], [48, 36], [0, 58], [4, -58], [150, 10], [-140, -8]]
  .map(([lon, lat]) => ({ lon: (lon * Math.PI) / 180, lat: (lat * Math.PI) / 180 }));

type Spot = { lon: number; lat: number };
type Vec = [number, number, number];
type Box = { x: number; y: number; w: number; h: number }; // x, y = centre

// A bucketed set of boxes, so overlap checks stay cheap with thousands.
export class Boxes {
  private cells = new Map<string, Box[]>();
  private size: number;
  constructor(size = 120) { this.size = size; }
  private each(b: Box, fn: (key: string) => boolean | void): boolean {
    const s = this.size;
    for (let i = Math.floor((b.x - b.w / 2) / s); i <= Math.floor((b.x + b.w / 2) / s); i++) {
      for (let j = Math.floor((b.y - b.h / 2) / s); j <= Math.floor((b.y + b.h / 2) / s); j++) {
        if (fn(`${i},${j}`)) return true;
      }
    }
    return false;
  }
  hits(b: Box): boolean {
    return this.each(b, (k) => this.cells.get(k)?.some((o) =>
      Math.abs(o.x - b.x) * 2 < o.w + b.w && Math.abs(o.y - b.y) * 2 < o.h + b.h) ?? false);
  }
  add(b: Box) {
    this.each(b, (k) => {
      const list = this.cells.get(k);
      if (list) list.push(b); else this.cells.set(k, [b]);
    });
  }
}

export function shorten(text: string, max: number): string {
  const t = text.replace(/\s+/g, " ").trim();
  return t.length <= max ? t : t.slice(0, max - 1).trimEnd() + "…";
}

export function plate(title: string, tier: 0 | 1 | 2 | 3, boost = 1): { w: number; h: number } {
  const t = TIERS[tier];
  const chars = Math.min(title.length, t.chars);
  return { w: (chars * t.font * 0.55 + t.pad * 2) * boost, h: t.h * boost };
}

// centerId names the node that stands for the target, if the data has one.
export function layoutMap(items: MapNode[], links: MapLink[], target: string, centerId?: string): MapLayout {
  const byId = new Map(items.map((n) => [n.id, n]));
  const center = centerId && byId.has(centerId) ? centerId : CENTER_ID;
  const out = new Map<string, string[]>();
  const hasParent = new Set<string>();
  for (const l of links) {
    if (l.src === l.dst || !byId.has(l.src) || !byId.has(l.dst)) continue;
    const list = out.get(l.src);
    if (list) list.push(l.dst); else out.set(l.src, [l.dst]);
    hasParent.add(l.dst);
  }

  // Who hangs from whom. Hubs hang from the target; the rest from the first
  // node that leads to them.
  const parent = new Map<string, string>();
  const clusters = new Map<string, string[]>([[center, []]]); // head -> members, parents first
  const seen = new Set<string>([center]);
  const openCluster = (id: string) => {
    if (seen.has(id)) return;
    seen.add(id);
    parent.set(id, center);
    clusters.set(id, []);
  };
  const leads = (id: string) => (out.get(id)?.length ?? 0) > 0;
  const attach = (id: string) => { // straight under the target: a cluster if it leads anywhere
    if (seen.has(id)) return;
    if (leads(id)) { openCluster(id); return; }
    seen.add(id);
    parent.set(id, center);
    clusters.get(center)?.push(id);
  };
  const fill = (head: string) => {
    const members = clusters.get(head) ?? [];
    const queue = [head];
    for (let i = 0; i < queue.length; i++) {
      for (const to of out.get(queue[i]) ?? []) {
        if (seen.has(to)) continue;
        seen.add(to);
        parent.set(to, queue[i]);
        members.push(to);
        queue.push(to);
      }
    }
  };
  for (const n of items) if (n.hub) openCluster(n.id);
  for (const head of [...clusters.keys()]) if (head !== center) fill(head);
  for (const to of out.get(center) ?? []) attach(to);
  for (const n of items) if (!hasParent.has(n.id)) attach(n.id);
  for (const head of [...clusters.keys()]) if (head !== center) fill(head);
  for (const n of items) { // only loops are left
    if (seen.has(n.id)) continue;
    openCluster(n.id);
    fill(n.id);
  }

  // Each group is laid out flat on its own, then set into space.
  const nodes: Placed[] = [];
  const at = new Map<string, number>();
  const put = (p: Placed) => { at.set(p.id, nodes.length); nodes.push(p); };
  const centerNode = byId.get(center) ?? null;
  put({ id: center, node: centerNode, title: target || centerNode?.title || "target", tier: 0, x: 0, y: 0, z: 0, up: -1, group: 0 });

  type Flat = { id: string; node: MapNode; tier: 1 | 2 | 3; x: number; y: number };
  const arrange = (head: string | null, members: string[]): { flat: Flat[]; reach: number } => {
    const taken = new Boxes();
    const spot = new Map<string, { x: number; y: number }>();
    const flat: Flat[] = [];
    let reach = 30;
    const set = (id: string, node: MapNode, tier: 1 | 2 | 3, x: number, y: number, w: number, h: number) => {
      taken.add({ x, y, w, h });
      spot.set(id, { x, y });
      flat.push({ id, node, tier, x, y });
      reach = Math.max(reach, Math.hypot(Math.abs(x) + w / 2, Math.abs(y) + h / 2));
    };
    const headNode = head ? byId.get(head) : undefined;
    if (head && headNode) {
      const p = plate(headNode.title, 1, headNode.boost);
      set(head, headNode, 1, 0, 0, p.w + 16, p.h + 14);
    }
    let named = 0;
    const step = new Map<string, number>(); // where each parent's spiral got to
    for (const id of members) {
      const n = byId.get(id);
      if (!n) continue;
      const tier = leads(id) ? 2 : 3;
      const big = tier === 2 || isFlaw(n) || named < LABELLED_PER_CLUSTER;
      if (big) named++;
      const p = plate(n.title, tier, n.boost);
      // a vulnerability also needs room for the light around it
      const w = isFlaw(n) ? p.w + 46 : big ? p.w + 18 : 46;
      const h = isFlaw(n) ? p.h + 44 : big ? p.h + 14 : 24;
      const from = spot.get(parent.get(id) ?? "") ?? { x: 0, y: 0 };
      const key = `${parent.get(id)}|${big}`;
      let i = step.get(key) ?? 1;
      let [x, y] = [0, 0];
      for (; ; i++) {
        const r = 13 * Math.sqrt(i);
        x = from.x + r * Math.cos(i * GOLDEN) * 1.6;
        y = from.y + r * Math.sin(i * GOLDEN);
        if (!taken.hits({ x, y, w, h })) break;
      }
      step.set(key, i);
      set(id, n, tier, x, y, w, h);
    }
    return { flat, reach };
  };
  const groups: Array<{ flat: Flat[]; reach: number }> = [];
  for (const [head, members] of clusters) if (head !== center) groups.push(arrange(head, members));
  const loose = clusters.get(center) ?? [];
  for (let i = 0; i < loose.length; i += LOOSE_PER_GROUP) groups.push(arrange(null, loose.slice(i, i + LOOSE_PER_GROUP)));

  // Everything is scaled to fit the screen, so a system only gets more room by
  // taking empty sky: spread them all as far as that goes without a larger
  // universe.
  const tight = settle(groups.map((g) => g.reach));
  let { radius, spots } = tight;
  let spread = 1;
  for (const more of [3, 2.5, 2.1, 1.8, 1.55, 1.35, 1.2, 1.1]) {
    const wide = settle(groups.map((g) => g.reach * more), tight.radius * 1.01);
    if (!wide) continue;
    ({ radius, spots } = wide);
    spread = more;
    break;
  }
  groups.forEach((g, i) => {
    for (const f of g.flat) {
      // systems lie at different distances, and a system has depth of its own
      const far = 0.86 + 0.2 * ((i * 0.618) % 1) + (f.tier === 1 ? 0 : (scatter(f.id) - 0.5) * Math.min(0.3, (g.reach / radius) * 0.9));
      const [x, y, z] = bend(spots[i], f.x * spread, f.y * spread, radius).map((v) => v * far);
      put({ id: f.id, node: f.node, title: f.node.title, tier: f.tier, x, y: y * FLATTEN, z, up: 0, group: i + 1 });
    }
  });
  for (const n of nodes) if (n.tier !== 0) n.up = at.get(parent.get(n.id) ?? center) ?? 0;

  const lines: MapLayout["lines"] = [];
  const join = (src: string, dst: string, tree: boolean) => {
    const from = at.get(src);
    const to = at.get(dst);
    if (from !== undefined && to !== undefined) lines.push({ from, to, tree, hit: false });
  };
  for (const [id, p] of parent) join(p, id, true);
  const drawn = new Set<string>();
  for (const l of links) {
    const key = `${l.src}|${l.dst}`;
    if (l.src === l.dst || parent.get(l.dst) === l.src || drawn.has(key)) continue;
    drawn.add(key);
    join(l.src, l.dst, false);
  }

  // the star furthest out decides how much has to fit in view
  const edge = nodes.reduce((far, n) => Math.max(far, Math.hypot(n.x, n.y, n.z)), MIN_RADIUS * 0.8);
  return { nodes, lines: markPaths(nodes, lines), radius: edge };
}

// The way from the target to every vulnerability is the line that matters. A
// stretch shared by several takes the colour of the worst.
function markPaths(nodes: Placed[], lines: MapLayout["lines"]): MapLayout["lines"] {
  const on = new Map<number, Severity>();
  const hits = nodes.flatMap((n, i) => (!n.gone && n.node?.tone === "hit" ? [i] : [])).sort((a, b) => rankOf(nodes[a].node) - rankOf(nodes[b].node));
  for (const start of hits) {
    for (let i = start; i > 0 && !on.has(i); i = nodes[i].up) on.set(i, nodes[start].node?.sev ?? "info");
  }
  return lines.map((l) => ({ ...l, hit: l.tree && on.has(l.to), sev: on.get(l.to) }));
}

// Node indexes from the target out to one node, both included.
export function routeTo(layout: MapLayout, id: string): number[] {
  const route: number[] = [];
  for (let i = layout.nodes.findIndex((n) => n.id === id); i >= 0; i = layout.nodes[i].up) route.unshift(i);
  return route;
}

// The map as it stood at one moment. Nothing moves: nodes only appear.
export function atTime(layout: MapLayout, time: number): MapLayout {
  const nodes = layout.nodes.map((p): Placed => {
    const log = p.node?.log;
    if (!p.node || !log || log.length === 0) return p;
    let tone = log[0][1];
    for (const [when, next] of log) if (when <= time) tone = next;
    const node = { ...p.node, tone, working: Boolean(p.node.probe) && tone === "live" };
    return { ...p, node, gone: p.tier !== 0 && time < log[0][0] };
  });
  const lines = layout.lines.filter((l) => !nodes[l.from].gone && !nodes[l.to].gone);
  return { ...layout, nodes, lines: markPaths(nodes, lines) };
}

function toward({ lon, lat }: Spot): Vec {
  return [Math.cos(lat) * Math.sin(lon), -Math.sin(lat), Math.cos(lat) * Math.cos(lon)];
}

// A steady number from 0 to 1 for an id.
function scatter(id: string): number {
  let h = 2166136261;
  for (let i = 0; i < id.length; i++) h = Math.imul(h ^ id.charCodeAt(i), 16777619);
  h ^= h >>> 15;
  return ((Math.imul(h, 2246822519) >>> 0) % 1000) / 1000;
}

// A point dx, dy away from a spot, at the same distance from the sun.
function bend(at: Spot, dx: number, dy: number, radius: number): Vec {
  const u = toward(at);
  const far = Math.hypot(dx, dy);
  if (far === 0) return [u[0] * radius, u[1] * radius, u[2] * radius];
  const east: Vec = [Math.cos(at.lon), 0, -Math.sin(at.lon)];
  const south: Vec = [Math.sin(at.lat) * Math.sin(at.lon), Math.cos(at.lat), Math.sin(at.lat) * Math.cos(at.lon)];
  const a = far / radius;
  const on = (i: 0 | 1 | 2) => radius * (Math.cos(a) * u[i] + Math.sin(a) * ((east[i] * dx + south[i] * dy) / far));
  return [on(0), on(1), on(2)];
}

// Evenly spread spots, keeping clear of the poles where a turn hides things.
function lattice(n: number): Spot[] {
  return Array.from({ length: n }, (_, i) => ({ lon: (i * GOLDEN) % (2 * Math.PI), lat: Math.asin(0.85 * (1 - (2 * i + 1) / n)) }));
}

// Finds a spot for every group and the smallest universe that holds them apart,
// or nothing if that would be larger than allowed.
function settle(reach: number[]): { radius: number; spots: Spot[] };
function settle(reach: number[], limit: number): { radius: number; spots: Spot[] } | null;
function settle(reach: number[], limit = Infinity): { radius: number; spots: Spot[] } | null {
  const most = reach.reduce((a, b) => Math.max(a, b), 0);
  const area = reach.reduce((sum, r) => sum + r * r, 0);
  let radius = Math.max(MIN_RADIUS, most / 1.7, Math.sqrt(area / 4 / 0.7));
  if (reach.length > 80) { // too many to fit one by one: an even spread does
    radius = Math.max(radius, most * Math.sqrt(reach.length) * 0.62);
    return radius <= limit ? { radius, spots: lattice(reach.length) } : null;
  }
  const grid = lattice(240);
  const order = grid.map((_, j) => grid[(j * 89) % grid.length]);
  // spots right in front of or behind the sun go last
  const clear = (s: Spot) => Math.abs(Math.sin(s.lon)) * Math.cos(s.lat) > 0.45 || Math.abs(s.lat) > 0.8;
  const tries = [...order.filter(clear), ...order.filter((s) => !clear(s))];
  for (; radius <= limit; radius *= 1.1) {
    const spots: Spot[] = [];
    const held: Array<{ v: Vec; r: number }> = [];
    for (const [i, r] of reach.entries()) {
      const free = (s: Spot) => {
        const v = toward(s);
        return held.every((h) => Math.acos(Math.min(1, Math.max(-1, v[0] * h.v[0] + v[1] * h.v[1] + v[2] * h.v[2]))) * radius >= (r + h.r) * 0.92);
      };
      const first = FIRST_SPOTS[i];
      const found = first && free(first) ? first : tries.find(free);
      if (!found) break;
      spots.push(found);
      held.push({ v: toward(found), r });
    }
    if (spots.length === reach.length) return { radius, spots };
  }
  return null;
}

// Hiding a kind must not cut its children loose: they move up to the nearest
// node that is still shown.
export function hideNodes(items: MapNode[], links: MapLink[], hidden: (n: MapNode) => boolean): { items: MapNode[]; links: MapLink[] } {
  const shown = items.filter((n) => !hidden(n));
  const visible = new Set(shown.map((n) => n.id));
  const up = new Map<string, string>();
  for (const l of links) if (!up.has(l.dst)) up.set(l.dst, l.src);
  const kept: MapLink[] = [];
  for (const l of links) {
    if (!visible.has(l.dst)) continue;
    let src: string | undefined = l.src;
    const walked = new Set<string>();
    while (src && !visible.has(src) && !walked.has(src)) { walked.add(src); src = up.get(src); }
    if (src && visible.has(src) && src !== l.dst) kept.push({ ...l, src });
  }
  return { items: shown, links: kept };
}
