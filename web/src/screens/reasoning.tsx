import { useEffect, useMemo, useState } from "react";
import { api, type ReasonRow } from "../api";
import { Skeleton } from "../components/skeleton";

// Reasoning screen: the scanner's case files. Every hypothesis, probe
// (with why), belief update, conclusion, and suppression — persisted
// during the scan so you can audit WHY the tool believes (or dismissed)
// anything.
export function ReasoningScreen(props: { scanId: string | null }) {
  const [rows, setRows] = useState<ReasonRow[] | null>(null);
  const [moduleFilter, setModuleFilter] = useState("");
  const [stepFilter, setStepFilter] = useState("");
  const [text, setText] = useState("");
  const [open, setOpen] = useState<string | null>(null); // null = all open

  useEffect(() => {
    if (!props.scanId) {
      setRows([]);
      return;
    }
    setRows(null);
    api.reasoning(props.scanId)
      .then(setRows)
      .catch(() => setRows([]));
  }, [props.scanId]);

  const modules = useMemo(() => [...new Set((rows ?? []).map((r) => r.module))].sort(), [rows]);
  const filtered = useMemo(
    () => (rows ?? []).filter((r) =>
      (!moduleFilter || r.module === moduleFilter) &&
      (!stepFilter || r.step === stepFilter) &&
      (!text || r.message.toLowerCase().includes(text.toLowerCase()))),
    [rows, moduleFilter, stepFilter, text],
  );
  // case files: group reasoning by module (each module's chain reads as a story)
  const byModule = useMemo(() => {
    const out: Record<string, ReasonRow[]> = {};
    for (const r of filtered) (out[r.module] ??= []).push(r);
    return out;
  }, [filtered]);

  if (!props.scanId) {
    return (
      <>
        <h2 className="sect">Reasoning</h2>
        <div className="panel soon"><p><b>No scan selected.</b></p>
          <p className="muted">Pick a scan in History — its reasoning log is persisted for post-scan review.</p></div>
      </>
    );
  }
  if (rows === null) {
    return <><h2 className="sect">Reasoning</h2><Skeleton lines={5} /></>;
  }

  return (
    <>
      <h2 className="sect">Reasoning</h2>
      <p className="muted small" style={{ marginBottom: 14 }}>
        {filtered.length} of {rows.length} reasoning steps · what the scanner hypothesized, probed, and concluded.
      </p>
      <div className="panel rfilter">
        <select value={moduleFilter} onChange={(e) => setModuleFilter(e.target.value)}>
          <option value="">All modules</option>
          {modules.map((m) => <option key={m} value={m}>{m}</option>)}
        </select>
        <select value={stepFilter} onChange={(e) => setStepFilter(e.target.value)}>
          <option value="">All steps</option>
          {["summary", "params", "noise", "auth", "hypothesis", "probe", "belief", "conclusion", "suppressed"].map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <input type="text" placeholder="search reasoning…" value={text} onChange={(e) => setText(e.target.value)} />
      </div>

      {Object.keys(byModule).length === 0 ? (
        <div className="panel soon"><p><b>No reasoning recorded for this filter.</b></p>
          <p className="muted">Scans started after the reasoning layer build their logs automatically.</p></div>
      ) : (
        Object.entries(byModule).map(([mod, steps]) => {
          const isOpen = open === null || open === mod;
          return (
            <div className="panel casefile" key={mod}>
              <div className="casefile-head" onClick={() => setOpen(isOpen && open === mod ? "" : mod)}>
                <span className="chip info cf-mod">{mod}</span>
                <span className="muted small">{steps.length} steps</span>
                <span className="muted small cf-n">{isOpen ? "▾" : "▸"}</span>
              </div>
              {isOpen && (
                <div className="casefile-body">
                  {steps.map((r) => (
                    <div className="rstep" key={r.id}>
                      <span className={`rs-k rs-${r.step}`}>{r.step}</span>
                      <span className="rs-m">{r.message}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })
      )}
    </>
  );
}
