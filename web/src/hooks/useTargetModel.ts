import { useEffect, useState } from "react";
import { api, type TargetModel } from "../api";

// The target model of one scan, with a reason whenever there is none. While
// the scan runs the model is not built yet, so keep asking until it is.
export function useTargetModel(scanId: string | null): { model: TargetModel | null; state: "loading" | "building" | "missing" | "ready" } {
  const [res, setRes] = useState<{ id: string; model: TargetModel | null; state: "building" | "missing" | "ready" } | null>(null);
  useEffect(() => {
    if (!scanId) return;
    let alive = true;
    let timer = 0;
    const load = async () => {
      let model: TargetModel | null = null;
      let running = false;
      try {
        model = (await api.profile(scanId)).profile;
        if (!model) running = (await api.getScan(scanId)).scan.status === "running";
      } catch { /* shown as missing */ }
      if (!alive) return;
      setRes({ id: scanId, model, state: model ? "ready" : running ? "building" : "missing" });
      if (running) timer = window.setTimeout(() => void load(), 3000);
    };
    void load();
    return () => { alive = false; window.clearTimeout(timer); };
  }, [scanId]);
  if (!scanId) return { model: null, state: "missing" };
  return res?.id === scanId ? res : { model: null, state: "loading" };
}

export const noModelText = {
  building: { title: "The scan is still running.", body: "The target model is built after discovery. This page fills in by itself when it is ready." },
  missing: { title: "No target model for this scan.", body: "The target was unreachable while profiling, or the scan is older than this feature." },
};
