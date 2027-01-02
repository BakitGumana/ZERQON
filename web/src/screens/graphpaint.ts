import { Boxes, isFlaw, rankOf, routeTo, shorten, TIERS, type MapLayout, type Placed, type Severity, type Tone } from "./graphlayout";
import { coreOf, glowOf, paintAura, paintSky, spikesOf, streaksOf } from "./graphsky";

// Paints the map as a universe: the target is the sun, every goal or host a
// star system around it, and everything found is a star. Light means
// something: covered ground glows, untouched ground is dark rock, and the
// vulnerabilities burn brightest. Names sit under their star where there is
// room; zooming in, or pointing at a star, brings the rest out.
//
// The scene is never quite still: stars twinkle, the sun breathes, moons circle
// the heads of systems and light runs out along the lines. None of that moves a
// star or its name, and all of it stops for a reader who asked for less motion.

// yaw and pitch in radians, zoom 1 = everything in view
export type View = { yaw: number; pitch: number; zoom: number };
export type Spot = { id: string; x: number; y: number; w: number; h: number };
export type Scene = {
  layout: MapLayout;
  view: View;
  size: { w: number; h: number };
  selected: string | null;
  hover: string | null;
  lit: Set<string> | null; // everything else steps back
  only: boolean; // one severity is picked, so the rest steps back much further
  route: Set<string>; // the attack path being followed
  pulses: Map<string, number>; // node id -> when something happened to it
  now: number;
  still: boolean; // no motion
  sides: Map<string, number>; // where each name sat last time; paint keeps it up to date
};

// the reader asked their system for less motion
export const calm = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

export const PULSE_MS = 1600;
const EYE = 2.9; // distance of the eye in universe radii: how strong the depth is
const FLAT = 0.6; // how much of its width the universe is high, seen from the side
const MAX_SPARKS = 90; // lights running along lines at once
const ALL_NAMED = 70; // up to this many stars in view, every one keeps its name
const FONT = 'Inter, system-ui, -apple-system, "Segoe UI", sans-serif';
export const labelFont = (px: number, weight = 600) => `${weight} ${px}px ${FONT}`;

// Pixels per layout unit. Seen from above the universe is as high as it is wide,
// so tilting steps back a little and nothing leaves the view. The strip at the
// bottom belongs to the buttons.
export const scaleOf = (size: { w: number; h: number }, radius: number, view: View) => {
  const high = Math.hypot(FLAT * Math.cos(view.pitch), Math.sin(view.pitch));
  return (Math.max(80, Math.min(size.w - 48, (size.h - 96) / high)) / 2 / (radius * 1.08)) * view.zoom;
};

export type Palette = Record<"bg" | "core" | "frame" | "done" | "open" | "faint" | "text" | Severity, string>;
// The colours must be six-digit hex: the glows add their own transparency.
export function paletteOf(css: CSSStyleDeclaration): Palette {
  const v = (name: string) => css.getPropertyValue(name).trim();
  return {
    bg: v("--gm-bg"), core: v("--gm-core"), frame: v("--gm-frame"), done: v("--gm-done"),
    open: v("--gm-open"), faint: v("--gm-faint"), text: v("--gm-text"),
    critical: v("--gm-critical"), high: v("--gm-high"), medium: v("--gm-medium"), low: v("--gm-low"), info: v("--gm-info"),
  };
}

// One star, used on the map and in the key of a saved image. flare is how long
// its spikes are, in steps of a few radii.
const SUN = "#ff9a52"; // the sun is warm, so no finding is mistaken for it
export function drawStar(ctx: CanvasRenderingContext2D, color: Palette, tone: Tone | "sun", x: number, y: number, r: number, alpha: number, flare = 0, sev: Severity = "info") {
  const hue = tone === "sun" ? SUN : tone === "hit" || tone === "maybe" ? color[sev] : tone === "done" || tone === "live" ? color.done : tone === "out" ? color.faint : color.open;
  const reach = { sun: 8, hit: 7, done: 5, live: 4.6, maybe: 5.5, open: 2.6, out: 0 }[tone];
  const stretch = (img: HTMLCanvasElement, g: number, a: number) => {
    ctx.globalAlpha = Math.min(1, alpha * a);
    ctx.drawImage(img, x - g, y - g, g * 2, g * 2);
  };
  ctx.globalCompositeOperation = "lighter";
  if (reach > 0 && (tone !== "open" || r >= 2.6)) stretch(glowOf(hue), r * reach, { sun: 0.8, hit: 0.9, done: 0.8, live: 0.6, maybe: 0.85, open: 0.3, out: 0 }[tone]);
  if (flare > 0) stretch(spikesOf(hue, tone === "sun" || (tone === "hit" && sev === "critical")), r * 9 * flare, 0.95);
  ctx.globalCompositeOperation = "source-over";
  if (tone === "live" || tone === "maybe" || tone === "out") { // not settled: a ring, not a light
    ctx.globalAlpha = alpha;
    ctx.beginPath();
    ctx.arc(x, y, r, 0, Math.PI * 2);
    ctx.fillStyle = color.bg;
    ctx.fill();
    ctx.strokeStyle = hue;
    ctx.lineWidth = Math.max(tone === "maybe" ? 1.8 : 1, r * (tone === "maybe" ? 0.44 : 0.34));
    ctx.setLineDash(tone === "out" ? [2, 2] : []);
    ctx.stroke();
    ctx.setLineDash([]);
    return;
  }
  if (tone !== "open") { stretch(coreOf(hue), r * 1.55, 1); return; }
  ctx.globalAlpha = alpha; // untouched ground gives no light of its own
  ctx.fillStyle = hue;
  ctx.beginPath();
  ctx.arc(x, y, r, 0, Math.PI * 2);
  ctx.fill();
}

// css is asked for the colours, so a canvas that is not on the page works too
export function paint(canvas: HTMLCanvasElement, css: CSSStyleDeclaration, dpr: number, scene: Scene): Spot[] {
  const { layout, view, size, selected, hover, route } = scene;
  const ctx = canvas.getContext("2d");
  const color = paletteOf(css);
  if (!ctx || !color.bg) return []; // no colours: the map has just left the page
  const [pw, ph] = [Math.round(size.w * dpr), Math.round(size.h * dpr)];
  if (canvas.width !== pw || canvas.height !== ph) { canvas.width = pw; canvas.height = ph; }
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

  const R = layout.radius;
  const scale = scaleOf(size, R, view);
  const mid = { x: size.w / 2, y: (size.h - 48) / 2 };
  const [cy, sy, cp, sp] = [Math.cos(view.yaw), Math.sin(view.yaw), Math.cos(view.pitch), Math.sin(view.pitch)];
  // t: 1 = nearest to the reader, 0 = level with the sun, -1 = far side
  const project = (x: number, y: number, z: number) => {
    const x1 = x * cy + z * sy;
    const z1 = z * cy - x * sy;
    const t = (z1 * cp - y * sp) / R;
    const s = EYE / (EYE - t);
    return { x: mid.x + x1 * s * scale, y: mid.y + (y * cp + z1 * sp) * s * scale, t, s };
  };
  const pts = layout.nodes.map((n) => project(n.x, n.y, n.z));
  const fade = (t: number) => (t >= 0 ? 1 : Math.max(0.7, 1 + t * 0.3));
  const time = scene.still ? 0 : scene.now / 1000; // seconds
  // a slow swing between -1 and 1, out of step from star to star
  const sway = (i: number, speed = 1) => (scene.still ? 0 : Math.sin(time * speed * (0.8 + ((i * 0.37) % 1) * 0.9) + i * 2.4));
  const near = scene.lit ?? new Set<string>();
  const focused = scene.lit !== null;
  const dim = (id: string) => focused && !near.has(id);

  ctx.globalAlpha = 1;
  ctx.fillStyle = color.bg;
  ctx.fillRect(0, 0, size.w, size.h);

  paintSky(ctx, size, view, time);

  // now and then a shooting star crosses behind everything
  const turn = Math.floor(time / 6);
  const fly = (time % 6) / 0.9;
  if (!scene.still && fly < 1) {
    const from = { x: size.w * (0.1 + ((turn * 0.618) % 1) * 0.7), y: size.h * (0.05 + ((turn * 0.377) % 1) * 0.4) };
    const way = turn % 2 === 0 ? 1 : -1;
    const head = { x: from.x + way * fly * 340, y: from.y + fly * 130 };
    const tail = { x: head.x - way * 110, y: head.y - 42 };
    const streak = ctx.createLinearGradient(head.x, head.y, tail.x, tail.y);
    streak.addColorStop(0, color.core);
    streak.addColorStop(1, `${color.core}00`);
    ctx.globalAlpha = 0.6 * Math.sin(Math.PI * fly);
    ctx.strokeStyle = streak;
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(head.x, head.y);
    ctx.lineTo(tail.x, tail.y);
    ctx.stroke();
  }

  // a cloud of light around each system, as bright as the system is covered
  const clouds = new Map<number, { x0: number; y0: number; x1: number; y1: number; done: number; all: number; t: number }>();
  layout.nodes.forEach((n, i) => {
    if (n.gone || n.tier === 0 || n.node?.tone === "out") return;
    const g = clouds.get(n.group) ?? { x0: Infinity, y0: Infinity, x1: -Infinity, y1: -Infinity, done: 0, all: 0, t: 0 };
    clouds.set(n.group, g);
    g.all++;
    if (n.node?.tone !== "done" && n.node?.tone !== "hit") return;
    g.done++;
    g.t += pts[i].t;
    g.x0 = Math.min(g.x0, pts[i].x); g.x1 = Math.max(g.x1, pts[i].x);
    g.y0 = Math.min(g.y0, pts[i].y); g.y1 = Math.max(g.y1, pts[i].y);
  });
  ctx.globalCompositeOperation = "lighter";
  for (const [id, g] of clouds) {
    if (g.done === 0) continue;
    const [w, h] = [(g.x1 - g.x0) * 1.1 + 150 * scale, (g.y1 - g.y0) * 1.1 + 130 * scale];
    ctx.globalAlpha = (0.14 + 0.32 * (g.done / g.all)) * fade(g.t / g.done) * (focused ? 0.5 : 1) * (1 + 0.22 * sway(id, 0.6));
    ctx.drawImage(glowOf(color.done), (g.x0 + g.x1) / 2 - w, (g.y0 + g.y1) / 2 - h, w * 2, h * 2);
  }
  ctx.globalCompositeOperation = "source-over";

  // hundreds of lines meeting in one star would outshine it
  const crowd = new Map<number, number>();
  for (const l of layout.lines) crowd.set(l.from, (crowd.get(l.from) ?? 0) + 1);

  // constellation lines, the attack paths last so they stay on top
  for (const hits of [false, true]) {
    for (const l of layout.lines) {
      const a = layout.nodes[l.from];
      const b = layout.nodes[l.to];
      const followed = l.tree && route.has(b.id);
      if ((l.hit || followed) !== hits) continue;
      const [p, q] = [pts[l.from], pts[l.to]];
      const mine = followed || (focused && (a.id === selected || b.id === selected));
      const tone = b.node?.tone;
      const reached = tone === "done" || tone === "live";
      const depth = fade((p.t + q.t) / 2) * (focused && !mine && !near.has(b.id) ? (scene.only ? 0.12 : 0.3) : 1);
      ctx.strokeStyle = hits && l.sev ? color[l.sev] : tone === "maybe" ? color[b.node?.sev ?? "info"] : mine ? color.frame : reached ? color.done : color.faint;
      ctx.setLineDash(l.tree ? [] : [2, 5]);
      ctx.beginPath();
      ctx.moveTo(p.x, p.y);
      ctx.lineTo(q.x, q.y);
      if (hits) { // a wide faint stroke under the thin one reads as light
        ctx.globalAlpha = depth * (followed ? 0.3 : 0.16);
        ctx.lineWidth = followed ? 9 : 6;
        ctx.stroke();
      }
      ctx.globalAlpha = depth * (hits || mine ? 0.95 : 0.36 * Math.min(1, Math.max(0.22, 30 / (crowd.get(l.from) ?? 1))));
      ctx.lineWidth = followed ? 2.4 : hits || mine ? 1.4 : 0.8;
      ctx.stroke();
    }
  }
  ctx.setLineDash([]);

  // light runs outward along the ways that led somewhere
  if (!scene.still) {
    const lively = layout.lines.filter((l) => l.tree && (l.hit || layout.nodes[l.to].node?.tone === "done"));
    const every = Math.ceil(lively.length / MAX_SPARKS);
    ctx.globalCompositeOperation = "lighter";
    lively.forEach((l, i) => {
      if (!l.hit && i % every !== 0) return;
      const u = (time * (l.hit ? 0.42 : 0.24) + i * 0.381) % 1;
      const [p, q] = [pts[l.from], pts[l.to]];
      const g = l.hit ? 9 : 6;
      ctx.globalAlpha = Math.sin(Math.PI * u) * fade((p.t + q.t) / 2) * (dim(layout.nodes[l.to].id) ? 0.3 : 0.95);
      ctx.drawImage(glowOf(l.hit && l.sev ? color[l.sev] : color.done), p.x + (q.x - p.x) * u - g, p.y + (q.y - p.y) * u - g, g * 2, g * 2);
    });
    ctx.globalCompositeOperation = "source-over";
  }

  // a comet runs from the sun to whatever a worker is on right now
  layout.nodes.forEach((n, i) => {
    if (!n.node?.working || n.gone || scene.still) return;
    const way = routeTo(layout, n.id).map((j) => pts[j]);
    const head = ((scene.now / 2400 + i * 0.37) % 1) * (way.length - 1);
    for (let tail = 30; tail >= 0; tail--) {
      const u = Math.max(0, head - tail * 0.009);
      const [a, b] = [way[Math.floor(u)], way[Math.min(way.length - 1, Math.floor(u) + 1)]];
      const f = u - Math.floor(u);
      const [x, y] = [a.x + (b.x - a.x) * f, a.y + (b.y - a.y) * f];
      if (tail === 0) { drawStar(ctx, color, "sun", x, y, 2.4, 1); continue; }
      ctx.globalAlpha = 0.4 * (1 - tail / 31);
      ctx.fillStyle = color.core;
      ctx.beginPath();
      ctx.arc(x, y, 2.2 * (1 - tail / 40), 0, Math.PI * 2);
      ctx.fill();
    }
  });

  // the stars themselves: the sun first, so it never hides one, then far to near
  const grow = Math.min(2.6, Math.max(0.68, 1.2 * Math.sqrt(scale)));
  const radiusOf = (i: number) => {
    const n = layout.nodes[i];
    const bright = n.tier === 0 ? 1 : n.node?.tone === "hit" ? 1.7 : n.node?.tone === "maybe" ? 1.6 : 1;
    return Math.max(layout.nodes.length > 250 ? 0 : 2.6, TIERS[n.tier].star * grow * pts[i].s * bright * (n.tier === 0 ? 1 : n.node?.boost ?? 1));
  };
  const shown = layout.nodes.map((p, i) => ({ p, i, ...pts[i], r: radiusOf(i) }))
    .filter((n) => !n.p.gone && n.x > -200 && n.y > -80 && n.x < size.w + 200 && n.y < size.h + 80)
    .sort((a, b) => Number(b.p.tier === 0) - Number(a.p.tier === 0) || a.t - b.t);
  const SPIKES: Record<Severity, number> = { critical: 1.6, high: 1.25, medium: 0.9, low: 0.7, info: 0.4 };
  const flareOf = ({ tier, node }: Placed) => {
    if (tier === 0) return 1.5;
    if (isFlaw(node)) return SPIKES[node?.sev ?? "info"] * (node?.tone === "hit" ? 1 : 0.55);
    return node?.tone !== "done" || (layout.nodes.length > 1000 && tier === 3 && view.zoom < 2) ? 0 : 0.8; // too small to see there, and slow
  };
  // with many vulnerabilities in view their rings and spikes draw in
  const room = Math.min(1, Math.max(0.35, Math.sqrt((24 * view.zoom ** 2) / Math.max(1, layout.nodes.filter((n) => isFlaw(n.node)).length))));
  const spots: Spot[] = [];
  for (const n of shown) {
    const tone = n.p.node?.tone ?? "open";
    if (n.p.tier === 0) { // fine streaks around the sun, turning slowly
      const g = n.r * (6.4 + 0.5 * sway(1, 0.7));
      ctx.save();
      ctx.translate(n.x, n.y);
      ctx.rotate(time * 0.02);
      ctx.globalCompositeOperation = "lighter";
      ctx.globalAlpha = 0.6;
      ctx.drawImage(streaksOf(SUN), -g, -g, g * 2, g * 2);
      ctx.restore();
    }
    const alpha = (dim(n.p.id) ? (scene.only ? 0.16 : 0.5) : 1) * fade(n.t);
    const sev = n.p.node?.sev ?? "info";
    const hue = isFlaw(n.p.node) ? color[sev] : tone === "open" || tone === "out" ? color.faint : color.done;
    // a severe one beats like a heart
    const beat = scene.still || !isFlaw(n.p.node) || sev !== "critical" ? 1 : 1 + 0.16 * Math.max(0, Math.sin(time * 3.4 + n.i)) ** 3;
    if (isFlaw(n.p.node) && n.p.tier > 0) paintAura(ctx, sev, hue, n, alpha * (tone === "hit" ? 1 : 0.7), time, n.i, scene.still, room);
    drawStar(ctx, color, n.p.tier === 0 ? "sun" : tone, n.x, n.y, n.r * beat * (1 + (tone === "open" || tone === "out" ? 0 : 0.13) * sway(n.i, 1.6)), alpha,
      flareOf(n.p) * (isFlaw(n.p.node) ? room : 1) * (1 + 0.12 * sway(n.i + 5, 1.3)), sev);
    if (n.p.tier === 1) { // the head of a system carries an orbit
      ctx.globalAlpha = alpha * 0.55;
      ctx.strokeStyle = hue;
      ctx.lineWidth = 1;
      ctx.beginPath();
      const [wideR, highR] = [n.r * 2.9, n.r * Math.max(0.5, 2.9 * Math.abs(Math.sin(view.pitch + 0.3)))];
      ctx.ellipse(n.x, n.y, wideR, highR, -0.25, 0, Math.PI * 2);
      ctx.stroke();
      const a = time * (0.7 + (n.i % 5) * 0.12) + n.i; // its moon
      const [mx, my] = [Math.cos(a) * wideR, Math.sin(a) * highR];
      ctx.globalAlpha = alpha;
      ctx.fillStyle = color.text;
      ctx.beginPath();
      ctx.arc(n.x + mx * Math.cos(-0.25) - my * Math.sin(-0.25), n.y + mx * Math.sin(-0.25) + my * Math.cos(-0.25), Math.max(1.3, n.r * 0.28), 0, Math.PI * 2);
      ctx.fill();
    }
    const reach = Math.max(18, n.r * 2.6);
    spots.push({ id: n.p.id, x: n.x, y: n.y, w: reach, h: reach });
  }
  const starSpots = spots.slice();

  // Names. On a map of normal size every star keeps its name all the way round;
  // one that would cover another moves to a free side of its star. With more
  // stars than that the important ones go first, then whoever still fits. Both
  // ways a name stays where it was while it can, so turning does not make the
  // names flicker.
  const { sides } = scene;
  const inView = layout.nodes.length / Math.max(1, view.zoom) ** 2;
  const all = inView <= ALL_NAMED;
  const crowded = inView > 250; // then untouched leaves stay nameless
  const weight = (p: Placed) =>
    p.id === selected ? 0 : p.id === hover ? 1 : p.tier === 0 ? 2 : route.has(p.id) ? 2.5 : isFlaw(p.node) ? 3 + rankOf(p.node) * 0.15
      : p.tier === 1 ? 3.25 : near.has(p.id) ? 4 : p.node?.tone === "live" ? 6 : 5 + p.tier;
  const order = shown
    .map((n) => {
      const first = weight(n.p);
      const kept = sides.has(n.p.id);
      const behind = !all && first > 3.7 && n.t < (kept ? -0.2 : 0);
      return { ...n, kept, rank: first + (behind ? 10 : 0) - (kept && first > 3.7 ? 0.5 : 0) };
    })
    .sort((a, b) => a.rank - b.rank || a.i - b.i);
  const was = new Map(sides);
  sides.clear();
  const used = new Boxes();
  // no name may cover the sun or a vulnerability
  for (const n of shown) if (n.p.tier === 0 || isFlaw(n.p.node)) used.add({ x: n.x, y: n.y, w: n.r * 2, h: n.r * 2 });
  const k = Math.min(1.25, Math.max(0.9, scale));
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.lineJoin = "round";
  let tries = 0;
  for (const n of order) {
    if (scene.only && dim(n.p.id) && n.p.tier > 1) continue; // only the picked severity keeps its names
    const t = TIERS[n.p.tier];
    const forced = n.rank <= 1;
    // measuring text is slow, so stop once the view is surely full
    const plain = crowded && n.p.tier === 3 && n.p.node?.tone === "open" && !near.has(n.p.id);
    const far = n.t < (n.kept ? -0.3 : -0.15) && n.p.tier > 1 && !isFlaw(n.p.node);
    if (!forced && !all && (plain || far || tries > 700)) continue;
    tries++;
    const text = shorten(n.p.title, forced ? 60 : t.chars);
    const px = Math.max(11, t.font * k * (1 + n.t * 0.14) * Math.min(1.15, n.p.node?.boost ?? 1));
    ctx.font = labelFont(px, n.p.tier < 2 || isFlaw(n.p.node) ? 650 : 500);
    const w = ctx.measureText(text).width + 10;
    const h = px * 1.3;
    const gap = n.r + (n.p.tier === 1 ? n.r * 0.9 : 3) + px * 0.75;
    const aside = n.r * (n.p.tier === 1 ? 2.9 : 1) + 3 + w / 2;
    // below, above, right, left, then further below and above
    const places = [[0, gap], [0, -gap], [aside, 0], [-aside, 0], [0, gap + h], [0, -gap - h], [0, gap + h * 2], [0, -gap - h * 2]];
    // a name stays inside the picture as long as its star does
    const hold = (v: number, star: number, span: number, room: number) => (star < 0 || star > room || span > room ? v : Math.min(room - span / 2, Math.max(span / 2, v)));
    const boxAt = (side: number) => ({ x: hold(n.x + places[side][0], n.x, w, size.w), y: hold(n.y + places[side][1], n.y, h, size.h), w, h });
    const last = was.get(n.p.id) ?? 0;
    const choices = all || forced || isFlaw(n.p.node) ? [...(last < 4 ? [last] : []), ...places.keys()] : [0]; // from further out it comes back when it can
    const free = choices.find((side) => !used.hits(boxAt(side)));
    if (free === undefined && !forced && !all) continue;
    const side = free ?? last;
    const box = boxAt(side);
    used.add(box);
    sides.set(n.p.id, side);
    const tone = n.p.node?.tone;
    ctx.globalAlpha = (dim(n.p.id) ? 0.5 : 1) * (forced ? 1 : fade(n.t));
    ctx.strokeStyle = color.bg; // keeps lines and glow from running through the letters
    ctx.lineWidth = 4;
    ctx.strokeText(text, box.x, box.y);
    ctx.fillStyle = n.p.tier === 0 ? color.core : isFlaw(n.p.node) ? color[n.p.node?.sev ?? "info"] : tone === "open" || tone === "out" ? color.faint : color.text;
    ctx.fillText(text, box.x, box.y);
    spots.push({ id: n.p.id, ...box });
  }

  // rings: the selected star, something that just happened, and (without
  // motion) a star a worker is on
  const ring = (s: Spot, more: number, alpha: number) => {
    ctx.globalAlpha = alpha;
    ctx.strokeStyle = color.frame;
    ctx.lineWidth = 1.6;
    ctx.beginPath();
    ctx.arc(s.x, s.y, s.w / 2 + more, 0, Math.PI * 2);
    ctx.stroke();
  };
  const busy = new Set(scene.still ? layout.nodes.filter((n) => n.node?.working).map((n) => n.id) : []);
  for (const s of starSpots) {
    if (s.id === selected) ring(s, 5, 1);
    else if (s.id === hover) ring(s, 3, 0.7);
    if (busy.has(s.id)) ring(s, 1, 0.8);
    const since = scene.pulses.get(s.id);
    const age = since === undefined ? 1 : (scene.now - since) / PULSE_MS;
    if (age >= 0 && age < 1) ring(s, scene.still ? 4 : age * 42, scene.still ? 0.9 : 1 - age);
  }
  ctx.globalAlpha = 1;
  return spots;
}
