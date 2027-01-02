import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { shorten, type MapLayout, type Severity, type Tone } from "./graphlayout";
import { calm, drawStar, labelFont, paint, paletteOf, PULSE_MS, scaleOf, type Spot, type View } from "./graphpaint";

// The map on the page: turning, zooming and picking. graphpaint.ts draws it.

const START: View = { yaw: 0, pitch: 0.2, zoom: 1 };
const MAX_PITCH = 1.35;

const clampPitch = (p: number) => Math.min(MAX_PITCH, Math.max(-MAX_PITCH, p));

export function GraphMap(props: {
  layout: MapLayout;
  selected: string | null;
  onSelect: (id: string | null) => void;
  onOpen: (id: string) => void; // double-click or Enter: show only this part
  lit: Set<string> | null;
  only: boolean;
  route: Set<string>;
  pulses: Map<string, number>;
  spin: boolean;
  card: (id: string) => ReactNode; // what the hover card says
  caption: string; // written on a saved image, with the key
  legend: Array<[Tone, string, Severity?]>;
  label: string;
  tools: ReactNode;
}) {
  const { layout, selected, onSelect, label, lit, only, route, pulses, spin: idleSpin } = props;
  const box = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const [size, setSize] = useState({ w: 0, h: 0 });
  const [over, setOver] = useState<{ id: string; x: number; y: number } | null>(null);
  const hover = over?.id ?? null;
  const [clock, setClock] = useState(() => performance.now());
  const touched = useRef(0); // when the reader last did something
  const [dragging, setDragging] = useState(false);
  const [view, setView] = useState<View>(START);
  const spots = useRef<Spot[]>([]);
  const sides = useRef(new Map<string, number>()); // where the names sit, so they stay there
  const latest = useRef(view); // ahead of `view` while events outrun the drawing
  const motion = useRef(0); // the running turn, if any

  const move = useCallback((next: Partial<View>) => {
    const v = { ...latest.current, ...next };
    latest.current = { yaw: v.yaw, pitch: clampPitch(v.pitch), zoom: Math.min(12, Math.max(0.5, v.zoom)) };
    setView(latest.current);
  }, []);
  const halt = useCallback(() => cancelAnimationFrame(motion.current), []);
  useEffect(() => halt, [halt]);
  const zoomBy = useCallback((factor: number) => move({ zoom: latest.current.zoom * factor }), [move]);

  // turn smoothly to a direction, the short way round
  const turnTo = useCallback((yaw: number, pitch: number) => {
    halt();
    const from = latest.current;
    const turn = ((yaw - from.yaw + Math.PI) % (2 * Math.PI) + 2 * Math.PI) % (2 * Math.PI) - Math.PI;
    if (calm()) { move({ yaw: from.yaw + turn, pitch }); return; }
    const t0 = performance.now();
    const tick = (now: number) => {
      const t = Math.min(1, Math.max(0, (now - t0) / 450));
      const e = 1 - (1 - t) ** 3;
      move({ yaw: from.yaw + turn * e, pitch: from.pitch + (clampPitch(pitch) - from.pitch) * e });
      if (t < 1) motion.current = requestAnimationFrame(tick);
    };
    motion.current = requestAnimationFrame(tick);
  }, [halt, move]);
  const turnBy = (yaw: number, pitch: number) => turnTo(latest.current.yaw + yaw, latest.current.pitch + pitch);

  // let go while moving and it keeps spinning for a moment
  const spin = useRef({ yaw: 0, pitch: 0, at: 0 }); // radians per ms
  const coast = () => {
    const v = { ...spin.current };
    if (calm() || performance.now() - v.at > 60) return;
    let last = performance.now();
    const tick = (now: number) => {
      const dt = Math.min(40, Math.max(0, now - last));
      last = now;
      move({ yaw: latest.current.yaw + v.yaw * dt, pitch: latest.current.pitch + v.pitch * dt });
      const drag = Math.exp(-dt / 320);
      v.yaw *= drag;
      v.pitch *= drag;
      if (Math.hypot(v.yaw, v.pitch) > 0.00004) motion.current = requestAnimationFrame(tick);
    };
    motion.current = requestAnimationFrame(tick);
  };

  // A star picked anywhere but on the map itself is brought to the front.
  const layoutNow = useRef(layout);
  useLayoutEffect(() => { layoutNow.current = layout; });
  const clicked = useRef<string | null>(null);
  useEffect(() => {
    const here = clicked.current === selected;
    clicked.current = null;
    const n = layoutNow.current.nodes.find((p) => p.id === selected);
    if (!n || n.tier === 0) return;
    const v = latest.current;
    const z1 = n.z * Math.cos(v.yaw) - n.x * Math.sin(v.yaw);
    if (here && z1 * Math.cos(v.pitch) - n.y * Math.sin(v.pitch) > 0) return;
    touched.current = performance.now();
    // a little off the middle, or it would cover the target, and away from the
    // details panel on the right
    const lat = Math.atan2(-n.y, Math.hypot(n.x, n.z));
    turnTo(-Math.atan2(n.x, n.z) - 0.25, lat + (lat > 0 ? -0.35 : 0.35));
  }, [selected, turnTo]);

  // The scene lives on a clock of its own, unless less motion is asked for.
  const resting = selected === null && over === null && !dragging;
  useEffect(() => {
    const newest = Math.max(0, ...pulses.values());
    if (!idleSpin && calm() && performance.now() > newest + PULSE_MS) return;
    let frame = 0;
    let last = performance.now();
    const tick = (now: number) => {
      if (now - last >= 30) {
        const dt = Math.min(100, now - last);
        last = now;
        if (idleSpin && resting && now - touched.current > 2500) move({ yaw: latest.current.yaw + dt * 0.00007 });
        setClock(now);
        if (!idleSpin && calm() && now > newest + PULSE_MS) return;
      }
      frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [pulses, idleSpin, resting, move]);

  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setSize({ w: el.clientWidth, h: el.clientHeight }));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    if (!canvas.current || size.w === 0) return;
    const el = canvas.current;
    const frame = requestAnimationFrame(() => {
      const scene = { layout, view, size, selected, hover, lit, only, route, pulses, now: clock, still: calm(), sides: sides.current };
      spots.current = paint(el, getComputedStyle(el), window.devicePixelRatio || 1, scene);
    });
    return () => cancelAnimationFrame(frame);
  }, [layout, size, selected, hover, view, lit, only, route, pulses, clock]);

  // React's wheel listener is passive, so the page would scroll along.
  useEffect(() => {
    const el = canvas.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      touched.current = performance.now();
      const px = e.deltaY * (e.deltaMode === 1 ? 33 : e.deltaMode === 2 ? 400 : 1);
      const step = Math.min(120, Math.max(-120, px)) * (e.ctrlKey && Math.abs(px) < 50 ? 5 : 1); // a pinch sends small steps
      zoomBy(Math.exp(-step / 600));
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [zoomBy]);

  // The view as it is, twice as sharp, with a line saying what it shows.
  const save = () => {
    const el = canvas.current;
    if (!el) return;
    const css = getComputedStyle(el);
    const sheet = document.createElement("canvas");
    paint(sheet, css, 2, { layout, view, size, selected, hover: null, lit, only, route, pulses: new Map(), now: clock, still: true, sides: new Map(sides.current) });
    const ctx = sheet.getContext("2d");
    if (!ctx) return;
    const color = paletteOf(css);
    ctx.font = labelFont(13);
    ctx.textAlign = "left";
    ctx.textBaseline = "alphabetic";
    ctx.globalAlpha = 0.85;
    ctx.fillStyle = color.bg;
    ctx.fillRect(0, size.h - 60, size.w, 60);
    let x = 22;
    for (const [tone, name, sev] of props.legend) {
      drawStar(ctx, color, tone, x, size.h - 44, 4, 1, 0, sev);
      ctx.globalAlpha = 1;
      ctx.fillStyle = color.faint;
      ctx.fillText(name, x + 14, size.h - 39.5);
      x += 38 + ctx.measureText(name).width;
    }
    ctx.fillText(shorten(props.caption, 160), 16, size.h - 16);
    sheet.toBlob((blob) => {
      if (!blob) return;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${props.caption.toLowerCase().replace(/[^a-z0-9.]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 80)}.png`;
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
    }, "image/png");
  };

  const find = (e: React.MouseEvent): string | null => {
    const r = e.currentTarget.getBoundingClientRect();
    const [x, y] = [e.clientX - r.left, e.clientY - r.top];
    for (let i = spots.current.length - 1; i >= 0; i--) { // last painted is on top
      const s = spots.current[i];
      if (Math.abs(s.x - x) <= s.w / 2 && Math.abs(s.y - y) <= s.h / 2) return s.id;
    }
    return null;
  };

  // one pointer turns the universe, two pinch; a press that never moved is a click
  const pointers = useRef(new Map<number, { x: number; y: number }>());
  const moved = useRef(0);
  const lift = (e: React.PointerEvent) => {
    pointers.current.delete(e.pointerId);
    if (pointers.current.size === 0) setDragging(false);
  };

  return (
    <div ref={box} className="gm">
      <canvas
        ref={canvas}
        className={dragging ? "drag" : hover ? "over" : undefined}
        tabIndex={0}
        role="img"
        aria-label={label}
        onPointerDown={(e) => {
          if (e.button !== 0) return;
          halt();
          touched.current = performance.now();
          spin.current = { yaw: 0, pitch: 0, at: 0 };
          if (pointers.current.size === 0) moved.current = 0;
          pointers.current.set(e.pointerId, { x: e.clientX, y: e.clientY });
          e.currentTarget.setPointerCapture(e.pointerId);
        }}
        onPointerMove={(e) => {
          const from = pointers.current.get(e.pointerId);
          if (!from) {
            touched.current = performance.now();
            const id = e.pointerType === "touch" ? null : find(e);
            const r = e.currentTarget.getBoundingClientRect();
            setOver(id ? { id, x: e.clientX - r.left, y: e.clientY - r.top } : null);
            return;
          }
          const to = { x: e.clientX, y: e.clientY };
          moved.current += Math.abs(to.x - from.x) + Math.abs(to.y - from.y);
          pointers.current.set(e.pointerId, to);
          if (moved.current < 5) return;
          setDragging(true);
          setOver(null);
          const other = [...pointers.current].find(([id]) => id !== e.pointerId)?.[1];
          if (other) {
            const before = Math.hypot(from.x - other.x, from.y - other.y) || 1;
            zoomBy(Math.hypot(to.x - other.x, to.y - other.y) / before);
            return;
          }
          // the surface under the pointer follows it
          const perPx = 1 / (scaleOf(size, layout.radius, latest.current) * layout.radius);
          const [yaw, pitch] = [(to.x - from.x) * perPx, (to.y - from.y) * perPx];
          move({ yaw: latest.current.yaw + yaw, pitch: latest.current.pitch + pitch });
          const now = performance.now();
          const dt = Math.max(8, now - spin.current.at);
          spin.current = { yaw: yaw / dt, pitch: pitch / dt, at: now };
        }}
        onPointerUp={(e) => {
          if (pointers.current.has(e.pointerId) && moved.current < 5) { clicked.current = find(e); onSelect(clicked.current); }
          touched.current = performance.now();
          lift(e);
          if (pointers.current.size === 0 && moved.current >= 5) coast();
        }}
        onPointerCancel={lift}
        onPointerLeave={() => setOver(null)}
        onDoubleClick={(e) => { const id = find(e); if (id) props.onOpen(id); }}
        onKeyDown={(e) => {
          const turn: Record<string, [number, number]> = { ArrowLeft: [0.35, 0], ArrowRight: [-0.35, 0], ArrowUp: [0, 0.25], ArrowDown: [0, -0.25] };
          if (e.ctrlKey || e.metaKey || e.altKey) return;
          if (turn[e.key]) turnBy(...turn[e.key]);
          else if (e.key === "+" || e.key === "=") zoomBy(1.25);
          else if (e.key === "-") zoomBy(0.8);
          else if (e.key === "0") { halt(); move(START); }
          else if (e.key === "Enter" && selected) props.onOpen(selected);
          else if (e.key === "Escape" && selected) onSelect(null);
          else return;
          touched.current = performance.now();
          e.preventDefault();
        }}
      />
      {over && (
        <div className="gm-card" aria-hidden="true" style={{
          left: over.x > size.w - 280 ? undefined : over.x + 16, right: over.x > size.w - 280 ? size.w - over.x + 16 : undefined,
          top: over.y > size.h - 150 ? undefined : over.y + 18, bottom: over.y > size.h - 150 ? size.h - over.y + 14 : undefined,
        }}>{props.card(over.id)}</div>
      )}
      <div className="gm-turn" role="group" aria-label="Turn and zoom" title="Drag to turn, scroll to zoom">
        <button type="button" className="b sm" aria-label="Zoom in" onClick={() => zoomBy(1.25)}>+</button>
        <button type="button" className="b sm" aria-label="Zoom out" onClick={() => zoomBy(0.8)}>−</button>
        <button type="button" className="b sm" aria-label="Turn left" onClick={() => turnBy(0.6, 0)}>←</button>
        <button type="button" className="b sm" aria-label="Turn right" onClick={() => turnBy(-0.6, 0)}>→</button>
      </div>
      <div className="gm-tools" role="group" aria-label="View">
        <button type="button" className="b sm" title="Back to the first view" onClick={() => { halt(); move(START); }}>Reset</button>
        {props.tools}
        <button type="button" className="b sm" title="Save this view as a PNG" onClick={save}>Save image</button>
      </div>
    </div>
  );
}
