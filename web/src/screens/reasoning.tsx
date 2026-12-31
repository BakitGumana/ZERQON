import { useEffect, useMemo, useState } from "react";
import { useKept } from "../hooks/useKept";
import { api, type ReasonRow } from "../api";
import { Select } from "../components/select";
import { Skeleton } from "../components/skeleton";

// Reasoning screen: the scanner's case files. Every hypothesis, probe
// (with why), belief update, conclusion, and suppression - persisted
// during the scan so you can audit WHY the tool believes (or dismissed)
// anything.
export function ReasoningScreen(props: { scanId: string | null }) {
  const [rows, setRows] = useState<ReasonRow[] | null>(null);
  const [moduleFilter, setModuleFilter] = useKept("reasoning.moduleFilter", "");
  const [stepFilter, setStepFilter] = useKept("reasoning.stepFilter", "");
  const [text, setText] = useKept("reasoning.text", "");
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

  const head = <header className="page-head"><div><h2>Reasoning</h2></div></header>;

  if (!props.scanId) {
    return (
      <>
        {head}
        <div className="panel soon"><p><b>No scan selected.</b></p>
          <p className="muted">Pick a scan in History - its reasoning log is persisted for post-scan review.</p></div>
      </>
    );
  }
  if (rows === null) {
    return <>{head}<Skeleton lines={5} /></>;
  }

  return (
    <>
      <header className="page-head">
        <div>
          <h2>Reasoning</h2>
          <p className="muted small">
            {filtered.length} of {rows.length} reasoning steps · what the scanner hypothesized, probed, and concluded.
          </p>
        </div>
      </header>
      <div className="panel rfilter">
        <Select value={moduleFilter} onChange={setModuleFilter}
          options={[{ value: "", label: "All modules" }, ...modules.map((m) => ({ value: m, label: m }))]} />
        <Select value={stepFilter} onChange={setStepFilter}
          options={[{ value: "", label: "All steps" }, ...["summary", "params", "noise", "auth", "hypothesis", "probe", "belief", "conclusion", "suppressed"].map((s) => ({ value: s, label: s }))]} />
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
