import { useEffect, useState } from "react";

// Toasts: a global feedback layer. Any module can call showToast() -
// the <Toasts /> component mounted in App renders them and auto-expires.
export type ToastKind = "ok" | "err" | "info";
type Toast = { id: number; message: string; kind: ToastKind };

let listeners: Array<(t: Toast) => void> = [];
let seq = 1;

// "Error: 500: {"error":"boom"}" → "boom"
function plainError(message: string): string {
  const said = message.match(/\{.*\}/s);
  if (said) {
    try {
      const e = (JSON.parse(said[0]) as { error?: unknown }).error;
      if (typeof e === "string" && e) return e;
    } catch { /* not JSON: show it as it came */ }
  }
  return message.replace(/^Error: /, "");
}

export function showToast(message: string, kind: ToastKind = "info") {
  const t: Toast = { id: seq++, message: kind === "err" ? plainError(message) : message, kind };
  listeners.forEach((l) => l(t));
}


// A screen's error line can be scrolled out of view; the toast never is.
export function useErrorToast(error: string) {
  useEffect(() => { if (error) showToast(error, "err"); }, [error]);
}

export function Toasts() {
  const [items, setItems] = useState<Toast[]>([]);
  useEffect(() => {
    const on = (t: Toast) => {
      setItems((prev) => [...prev, t]);
      window.setTimeout(() => setItems((prev) => prev.filter((x) => x.id !== t.id)), t.kind === "err" ? 9000 : 3800);
    };
    listeners.push(on);
    return () => {
      listeners = listeners.filter((l) => l !== on);
    };
  }, []);
  return (
    <div className="toasts">
      {items.map((t) => (
        <div key={t.id} className={`toast ${t.kind}`} role={t.kind === "err" ? "alert" : "status"}>
          {t.kind === "ok" ? "✓ " : t.kind === "err" ? "✕ " : ""}
          {t.message}
        </div>
      ))}
    </div>
  );
}
