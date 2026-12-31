import { useEffect, useMemo, useState } from "react";
import { useKept } from "../hooks/useKept";
import { api, type ReasonRow } from "../api";
import { Select } from "../components/select";
import { Skeleton } from "../components/skeleton";
import { useErrorToast } from "../components/toast";

// Reasoning screen: every hypothesis, probe, belief update, conclusion and
// suppression of one scan, kept so you can check WHY the tool believes or
// dismissed something. Grouped by module: each module's chain reads as a story.
const STEPS = ["summary", "params", "noise", "auth", "hypothesis", "probe", "belief", "conclusion", "suppressed"];

export function ReasoningScreen(props: { scanId: string | null }) {
  const [rows, setRows] = useState<ReasonRow[] | null>(null);
  const [err, setErr] = useState("");
  useErrorToast(err);
  const [pickedModule, setModule] = useKept("reasoning.moduleFilter", "");
  const [step, setStep] = useKept("reasoning.stepFilter", "");
  const [text, setText] = useKept("reasoning.text", "");
  const [closed, setClosed] = useState<Set<string>>(new Set());

  useEffect(() => {
    setErr("");
    if (!props.scanId) {
      setRows([]);
      return;
    }
    setRows(null);
    let live = true;
    api.reasoning(props.scanId)
      .then((r) => { if (live) setRows(r); })
      .catch((e) => { if (live) { setRows([]); setErr(String(e)); } });
    return () => { live = false; };
  }, [props.scanId]);

  const modules = useMemo(() => [...new Set((rows ?? []).map((r) => r.module))].sort(), [rows]);
  // a module kept from another scan may not exist in this one
  const module = modules.includes(pickedModule) ? pickedModule : "";
  const groups = useMemo(() => {
    const out = new Map<string, ReasonRow[]>();
    for (const r of rows ?? []) {
      if (module && r.module !== module) continue;
      if (step && r.step !== step) continue;
      if (!r.message.toLowerCase().includes(text.trim().toLowerCase())) continue;
      out.set(r.module, [...(out.get(r.module) ?? []), r]);
    }
    return [...out.entries()];
  }, [rows, module, step, text]);
  const count = groups.reduce((n, [, g]) => n + g.length, 0);

  const toggle = (m: string) => setClosed((prev) => {
    const next = new Set(prev);
    if (!next.delete(m)) next.add(m);
    return next;
  });

  return (
    <div className="scr fill">
      <header className="scr-head">
        <h2>Reasoning</h2>
        {!!rows?.length && <span className="muted sub">{count} of {rows.length} steps</span>}
      </header>
      {!props.scanId ? (
        <div className="card"><p className="none">No scan selected. Open one from History to read its reasoning.</p></div>
      ) : rows === null ? <Skeleton lines={5} /> : (
        <>
          <div className="scr-filter picks">
            <Select value={module} onChange={setModule}
              options={[{ value: "", label: "All modules" }, ...modules.map((m) => ({ value: m, label: m }))]} />
            <Select value={step} onChange={setStep}
              options={[{ value: "", label: "All steps" }, ...STEPS.map((s) => ({ value: s, label: s }))]} />
            <input type="search" aria-label="Search reasoning" placeholder="Search reasoning" value={text} onChange={(e) => setText(e.target.value)} />
          </div>
          <div className="card scr-steps">
            {groups.map(([m, steps]) => (
              <section key={m}>
                <button type="button" className="group" aria-expanded={!closed.has(m)} onClick={() => toggle(m)}>
                  <span aria-hidden="true">{closed.has(m) ? "▸" : "▾"}</span>{m}<span className="n">{steps.length}</span>
                </button>
                {!closed.has(m) && steps.map((r) => (
                  <div className="rstep" key={r.id}>
                    <span className={`rs-k rs-${r.step}`}>{r.step}</span>
                    <span className="rs-m">{r.message}</span>
                  </div>
                ))}
              </section>
            ))}
            {groups.length === 0 && (
              <p className="none">{err ? "The reasoning could not be loaded." : rows.length === 0 ? "This scan recorded no reasoning." : "No step matches."}</p>
            )}
          </div>
        </>
      )}
    </div>
  );
}
