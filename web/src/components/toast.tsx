// Toasts: a global feedback layer. Any module can call showToast() -
// the <Toasts /> component mounted in App renders them and auto-expires.
export type ToastKind = "ok" | "err" | "info";
type Toast = { id: number; message: string; kind: ToastKind };

let listeners: Array<(t: Toast) => void> = [];
let seq = 1;

export function showToast(message: string, kind: ToastKind = "info") {
  const t: Toast = { id: seq++, message, kind };
  listeners.forEach((l) => l(t));
}

import { useEffect, useState } from "react";

export function Toasts() {
  const [items, setItems] = useState<Toast[]>([]);
  useEffect(() => {
    const on = (t: Toast) => {
      setItems((prev) => [...prev, t]);
      window.setTimeout(() => setItems((prev) => prev.filter((x) => x.id !== t.id)), 3800);
    };
    listeners.push(on);
    return () => {
      listeners = listeners.filter((l) => l !== on);
    };
  }, []);
  return (
    <div className="toasts">
      {items.map((t) => (
        <div key={t.id} className={`toast ${t.kind}`}>
          {t.kind === "ok" ? "✓ " : t.kind === "err" ? "✕ " : ""}
          {t.message}
        </div>
      ))}
    </div>
  );
}
