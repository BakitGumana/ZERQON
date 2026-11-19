import { useEffect, useMemo, useRef, useState } from "react";
import { authedURL, type Scan } from "../api";
import type { ScreenKey } from "./sidebar";

// Command palette (Ctrl+K): jump to screens, scans and actions with a
// filtered, keyboard-driven list.
export function Palette(props: {
  open: boolean;
  onClose: () => void;
  onGo: (s: ScreenKey) => void;
  scans: Scan[];
  onOpenScan: (id: string) => void;
  runningId: string;
  runningTarget: string;
  onStopScan: (id: string) => void;
}) {
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (props.open) {
      setQ("");
      setSel(0);
      window.setTimeout(() => inputRef.current?.focus(), 30);
    }
  }, [props.open]);

  type Item = { label: string; hint: string; run: () => void };
  const items = useMemo<Item[]>(() => {
    const nav: Item[] = (
      [
        ["dashboard", "Go to Dashboard"], ["scan", "Go to Scan"], ["workspaces", "Go to Workspaces"],
        ["findings", "Go to Findings"],
        ["target", "Go to Target"], ["brain", "Go to Brain"], ["extracted", "Go to Extracted"],
        ["scraper", "Go to Scraper"],
        ["notebook", "Go to Notebook"], ["export", "Go to Export"],
        ["reasoning", "Go to Reasoning"], ["history", "Go to History"],
        ["modules", "Go to Modules"], ["templates", "Go to Templates"], ["settings", "Go to Settings"],
      ] as Array<[ScreenKey, string]>
    ).map(([key, label]) => ({ label, hint: "navigate", run: () => props.onGo(key) }));

    const actions: Item[] = [];
    if (props.runningId) {
      actions.push({ label: "View live scan", hint: "running", run: () => props.onGo("live") });
      actions.push({ label: "Stop running scan", hint: props.runningTarget, run: () => props.onStopScan(props.runningId) });
    }
    if (props.scans[0]) {
      actions.push({ label: "Export latest report (Markdown)", hint: props.scans[0].target, run: () => {
        window.open(authedURL(`/api/scans/${props.scans[0].id}/report?format=md`), "_blank");
      } });
    }
    const scanItems: Item[] = props.scans.slice(0, 20).map((s) => ({
      label: `Scan: ${s.target}`, hint: `${s.mode} · ${s.status}`,
      run: () => props.onOpenScan(s.id),
    }));
    return [...actions, ...nav, ...scanItems];
  }, [props.scans, props.runningId, props.runningTarget]);

  const filtered = useMemo(() => {
    const ql = q.toLowerCase();
    if (!ql) return items;
    return items.filter((i) => i.label.toLowerCase().includes(ql));
  }, [items, q]);

  useEffect(() => { setSel(0); }, [q]);

  if (!props.open) return null;

  const run = (i: Item) => {
    props.onClose();
    i.run();
  };

  return (
    <div className="modal-back" onClick={props.onClose}>
      <div className="palette panel" onClick={(e) => e.stopPropagation()}>
        <input
          ref={inputRef}
          type="text"
          placeholder="jump to… (screen, scan, action)"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") { e.preventDefault(); setSel((s) => Math.min(s + 1, filtered.length - 1)); }
            else if (e.key === "ArrowUp") { e.preventDefault(); setSel((s) => Math.max(s - 1, 0)); }
            else if (e.key === "Enter" && filtered[sel]) { run(filtered[sel]); }
            else if (e.key === "Escape") { props.onClose(); }
          }}
        />
        <div className="palette-list">
          {filtered.map((it, i) => (
            <div
              key={i}
              className={`palette-item ${i === sel ? "sel" : ""}`}
              onMouseEnter={() => setSel(i)}
              onClick={() => run(it)}
            >
              <span>{it.label}</span>
              <span className="muted small">{it.hint}</span>
            </div>
          ))}
          {filtered.length === 0 && <div className="muted small pad">no matches</div>}
        </div>
        <div className="palette-foot muted small">↑↓ move · Enter run · Esc close</div>
      </div>
    </div>
  );
}
