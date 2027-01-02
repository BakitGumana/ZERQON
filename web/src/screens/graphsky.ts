// The light in the universe map, in the manner of a telescope photograph: soft
// halos, white-hot cores, the thin spikes a bright star shows through a lens,
// and far behind them a quiet sky of coloured stars and galaxies. The sky means
// nothing, so it stays much dimmer than anything that was found. Each picture
// is drawn once and then only stretched, which keeps a busy map fast.

import type { Severity } from "./graphlayout";

const TAU = Math.PI * 2;
const pictures = new Map<string, HTMLCanvasElement>();

function picture(key: string, w: number, h: number, draw: (g: CanvasRenderingContext2D) => void): HTMLCanvasElement {
  const had = pictures.get(key);
  if (had) return had;
  const c = document.createElement("canvas");
  c.width = w;
  c.height = h;
  const g = c.getContext("2d");
  if (g) draw(g);
  pictures.set(key, c);
  return c;
}

// colours are six-digit hex; this adds the transparency
const clear = (color: string, alpha: number) => color + Math.round(Math.min(1, Math.max(0, alpha)) * 255).toString(16).padStart(2, "0");

function dice(seed: number) {
  return () => { seed = (seed * 16807) % 2147483647; return seed / 2147483647; };
}

// A soft round light.
export const glowOf = (color: string) => picture(`glow${color}`, 128, 128, (g) => {
  const light = g.createRadialGradient(64, 64, 0, 64, 64, 64);
  for (const [at, alpha] of [[0, 1], [0.12, 0.62], [0.3, 0.24], [0.6, 0.06], [1, 0]]) light.addColorStop(at, clear(color, alpha));
  g.fillStyle = light;
  g.fillRect(0, 0, 128, 128);
});

// The body of a star: white-hot, taking on its colour only at the rim.
export const coreOf = (color: string) => picture(`core${color}`, 128, 128, (g) => {
  const light = g.createRadialGradient(64, 64, 0, 64, 64, 64);
  light.addColorStop(0, "#ffffff");
  light.addColorStop(0.42, "#ffffff");
  light.addColorStop(0.62, clear(color, 0.95));
  light.addColorStop(1, clear(color, 0));
  g.fillStyle = light;
  g.fillRect(0, 0, 128, 128);
});

// Spikes: hair-thin, white at the star and coloured further out. The sun has
// eight, a smaller star four and a hint of the other four.
export const spikesOf = (color: string, sun: boolean) => picture(`spikes${color}${sun}`, sun ? 1024 : 256, sun ? 1024 : 256, (g) => {
  if (!sun) g.scale(0.25, 0.25); // small stars: a small picture is quicker to draw
  g.translate(512, 512);
  g.globalCompositeOperation = "lighter";
  for (let i = 0; i < 8; i++) {
    const slant = i % 2 === 1;
    const long = slant ? (sun ? 440 : 210) : 510;
    const half = slant ? (sun ? 3 : 7) : sun ? 5.5 : 13;
    const light = g.createLinearGradient(0, 0, long, 0);
    light.addColorStop(0, "#ffffff");
    light.addColorStop(0.16, clear(slant && sun ? "#ffe9d6" : color, 0.9));
    light.addColorStop(0.5, clear(slant && sun ? "#ffe9d6" : color, 0.38));
    light.addColorStop(1, clear(color, 0));
    g.save();
    g.rotate((i / 8) * TAU);
    g.fillStyle = light;
    g.beginPath();
    g.moveTo(0, -half);
    g.quadraticCurveTo(long * 0.16, -half * 0.22, long, 0);
    g.quadraticCurveTo(long * 0.16, half * 0.22, 0, half);
    g.fill();
    g.restore();
  }
});

// The fine streaks between the sun's spikes.
export const streaksOf = (color: string) => picture(`streaks${color}`, 512, 512, (g) => {
  const next = dice(41);
  g.translate(256, 256);
  g.globalCompositeOperation = "lighter";
  for (let i = 0; i < 150; i++) {
    const a = next() * TAU;
    const long = 70 + next() ** 2 * 180;
    const light = g.createLinearGradient(0, 0, Math.cos(a) * long, Math.sin(a) * long);
    light.addColorStop(0, clear(color, 0.5));
    light.addColorStop(0.4, clear(color, 0.16));
    light.addColorStop(1, clear(color, 0));
    g.strokeStyle = light;
    g.lineWidth = 0.8 + next() * 1.6;
    g.beginPath();
    g.moveTo(0, 0);
    g.lineTo(Math.cos(a) * long, Math.sin(a) * long);
    g.stroke();
  }
});

// A spiral galaxy seen at a slant: warm heart, blue arms, a few pink knots.
const galaxy = (seed: number, slant: number) => picture(`galaxy${seed}`, 900, 900, (g) => {
  const next = dice(seed);
  const bell = () => (next() + next() + next() - 1.5) / 1.5;
  g.translate(450, 450);
  g.rotate(-0.28);
  g.scale(1, slant);
  g.globalCompositeOperation = "lighter";
  const arm = () => { // somewhere along one of two arms, denser inside
    const u = next() ** 0.8;
    const a = u * 3.3 + (next() < 0.5 ? 0 : Math.PI) + bell() * 1.15;
    const r = 20 + u * 330 + bell() * 70;
    return { u, x: Math.cos(a) * r, y: Math.sin(a) * r };
  };
  const puff = (x: number, y: number, r: number, color: string, alpha: number) => {
    g.globalAlpha = alpha;
    g.drawImage(glowOf(color), x - r, y - r, r * 2, r * 2);
  };
  puff(0, 0, 440, "#6f86c9", 0.28);
  for (let i = 0; i < 260; i++) {
    const p = arm();
    puff(p.x, p.y, 60 + next() * 90, p.u < 0.3 ? "#c9a58a" : "#6f93dc", 0.075);
  }
  puff(0, 0, 210, "#e8c3a0", 0.5);
  puff(0, 0, 90, "#fff0dc", 0.6);
  // dark lanes of dust
  g.globalCompositeOperation = "destination-out";
  for (let i = 0; i < 70; i++) {
    const u = 0.08 + next() * 0.5;
    const a = u * 3.3 + 0.7 + (i % 2) * Math.PI + bell() * 0.12;
    const r = 20 + u * 330;
    puff(Math.cos(a) * r, Math.sin(a) * r, 14 + next() * 26, "#000000", 0.3);
  }
  g.globalCompositeOperation = "lighter";
  for (let i = 0; i < 5200; i++) {
    const p = arm();
    g.globalAlpha = 0.08 + next() ** 4 * 0.7;
    g.fillStyle = p.u < 0.25 ? "#ffe2c4" : next() < 0.05 ? "#ff9fb0" : "#b4cdff";
    const d = next() < 0.03 ? 2.2 : 1.2;
    g.fillRect(p.x, p.y, d, d / slant);
  }
  for (let i = 0; i < 26; i++) {
    const p = arm();
    if (p.u > 0.35) puff(p.x, p.y, 9 + next() * 12, next() < 0.3 ? "#ff8ea6" : "#8fc4ff", 0.7);
  }
});

// What surrounds a vulnerability. Each severity moves in its own way and has its
// own shape, so they can be told apart without colour and without motion too:
// (room: 1 = all it wants, less where many crowd together)
// critical erupts and sends out double shock waves, high has a broken ring
// turning around it, medium one slow ripple, low a single spark, info nothing.
export function paintAura(ctx: CanvasRenderingContext2D, sev: Severity, color: string, at: { x: number; y: number; r: number }, alpha: number, time: number, seed: number, still: boolean, room: number) {
  const { x, y, r } = at;
  const circle = (radius: number, width: number, a: number, from = 0, to = TAU) => {
    ctx.globalAlpha = Math.max(0, alpha * a);
    ctx.lineWidth = width;
    ctx.beginPath();
    ctx.arc(x, y, radius, from, to);
    ctx.stroke();
  };
  ctx.strokeStyle = color;
  ctx.globalCompositeOperation = "lighter";
  if (sev === "critical") {
    // tongues of fire licking out, each at its own pace
    ctx.lineCap = "round";
    for (let i = 0; i < 9; i++) {
      const a = (i / 9) * TAU + seed + time * 0.25;
      const long = r * (2.3 + (still ? 0.6 : 0.9 * Math.sin(time * (2.1 + (i % 4) * 0.6) + i * 1.9)));
      const lean = a + (still ? 0.35 : 0.5 * Math.sin(time * 1.3 + i));
      ctx.globalAlpha = alpha * 0.6;
      ctx.lineWidth = Math.max(1.2, r * 0.3);
      ctx.beginPath();
      ctx.moveTo(x + Math.cos(a) * r, y + Math.sin(a) * r);
      ctx.quadraticCurveTo(x + Math.cos(a) * r * 1.9, y + Math.sin(a) * r * 1.9, x + Math.cos(lean) * long, y + Math.sin(lean) * long);
      ctx.stroke();
    }
    ctx.lineCap = "butt";
    for (const lag of [0, 0.16]) {
      const u = still ? 0.45 + lag : (time * 0.55 + seed * 0.3 + 1 - lag) % 1;
      circle(r * (1.6 + u * 7 * room), 2.4 * (1 - u) + 0.4, (1 - u) * 0.85);
    }
  } else if (sev === "high") {
    const turn = time * 1.1 + seed;
    for (let i = 0; i < 3; i++) circle(r * 3, Math.max(1.4, r * 0.24), 0.85, turn + (i / 3) * TAU, turn + (i / 3) * TAU + 1.25);
    if (!still) { const u = (time * 0.4 + seed * 0.3) % 1; circle(r * (3 + u * 3 * room), 1.2, (1 - u) * 0.5); }
  } else if (sev === "medium") {
    const u = still ? 0.4 : (time * 0.28 + seed * 0.3) % 1;
    circle(r * (1.5 + u * 3.6 * room), 1.4, (1 - u) * 0.7);
  } else if (sev === "low") {
    const a = time * 0.9 + seed;
    circle(r * 2.5, 0.8, 0.3);
    ctx.globalAlpha = alpha;
    ctx.drawImage(glowOf(color), x + Math.cos(a) * r * 2.5 - 5, y + Math.sin(a) * r * 2.5 - 5, 10, 10);
  }
  ctx.globalCompositeOperation = "source-over";
}

// Where the sky's lights are, as directions from the sun. Half of the stars
// gather in a band, as the Milky Way does.
const HUES = ["#ffffff", "#dfe8ff", "#9fc0ff", "#ffd9b0", "#ffb070"];
const STARS = (() => {
  const next = dice(7);
  return Array.from({ length: 1300 }, (_, i) => {
    const lon = next() * TAU;
    const y = i % 2 === 0 ? (next() + next() + next() - 1.5) * 0.28 : next() * 2 - 1;
    const r = Math.sqrt(1 - y * y);
    const [x, z] = [Math.cos(lon) * r, Math.sin(lon) * r];
    const bright = next();
    return {
      x: x * 0.86 - y * 0.5, y: x * 0.5 + y * 0.86, z, // the band is tilted
      hue: HUES[Math.floor(next() ** 1.3 * HUES.length)],
      size: bright > 0.94 ? 3 + next() * 2.5 : bright > 0.8 ? 1.7 : 1.1, // the few big ones shine
      alpha: 0.14 + next() ** 2 * 0.5,
    };
  });
})();
const GALAXIES = [
  { x: 0.3, y: -0.14, z: -0.94, seed: 11, slant: 0.42, size: 0.8, alpha: 0.3 },
  { x: -0.86, y: 0.2, z: 0.47, seed: 23, slant: 0.6, size: 0.55, alpha: 0.27 },
  { x: 0.8, y: 0.22, z: 0.56, seed: 37, slant: 0.3, size: 0.46, alpha: 0.27 },
  { x: -0.42, y: 0.34, z: -0.84, seed: 23, slant: 0.6, size: 0.07, alpha: 0.5 },
  { x: 0.05, y: -0.47, z: -0.88, seed: 37, slant: 0.3, size: 0.05, alpha: 0.55 },
  { x: 0.55, y: 0.36, z: -0.75, seed: 11, slant: 0.42, size: 0.06, alpha: 0.5 },
];

// The sky is far away: it turns half as fast as the map and never grows.
export function paintSky(ctx: CanvasRenderingContext2D, size: { w: number; h: number }, view: { yaw: number; pitch: number }, time: number) {
  const wide = Math.hypot(size.w, size.h) * 0.62;
  const [yaw, pitch] = [view.yaw * 0.5 + time * 0.004, view.pitch * 0.5];
  const [cy, sy, cp, sp] = [Math.cos(yaw), Math.sin(yaw), Math.cos(pitch), Math.sin(pitch)];
  const see = (d: { x: number; y: number; z: number }) => {
    const z1 = d.z * cy - d.x * sy;
    return { x: size.w / 2 + (d.x * cy + d.z * sy) * wide, y: (size.h - 48) / 2 + (d.y * cp + z1 * sp) * wide, far: d.y * sp - z1 * cp };
  };
  ctx.globalCompositeOperation = "lighter";
  for (const d of GALAXIES) {
    const p = see(d);
    if (p.far <= 0) continue;
    const w = d.size * wide;
    ctx.globalAlpha = d.alpha * Math.min(1, p.far * 2.5); // it fades out before it leaves
    ctx.drawImage(galaxy(d.seed, d.slant), p.x - w / 2, p.y - w / 2, w, w);
  }
  for (const [i, d] of STARS.entries()) {
    const p = see(d);
    if (p.far <= 0 || p.x < -20 || p.y < -20 || p.x > size.w + 20 || p.y > size.h + 20) continue;
    const twinkle = i % 3 === 0 ? 1 + 0.5 * Math.sin(time * (1.2 + (i % 7) * 0.2) + i) : 1;
    if (d.size > 2) {
      const g = d.size * 2.6;
      ctx.globalAlpha = 0.42 * twinkle;
      ctx.drawImage(glowOf(d.hue), p.x - g, p.y - g, g * 2, g * 2);
      ctx.drawImage(spikesOf(d.hue, false), p.x - g * 1.5, p.y - g * 1.5, g * 3, g * 3);
      continue;
    }
    ctx.globalAlpha = d.alpha * twinkle;
    ctx.fillStyle = d.hue;
    ctx.fillRect(p.x, p.y, d.size, d.size);
  }
  ctx.globalCompositeOperation = "source-over";
}
