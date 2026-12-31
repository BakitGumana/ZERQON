import { useEffect, useState } from "react";
import { authedURL } from "../api";

// Shared report controls: the Export screen, the Autonomous campaign panel
// and the Surface header all drive the SAME narrative pipeline (one model
// pass over the scan's findings - v1 modules, chat drafts and v2 evidence
// store merged - stored in the scan metadata so every download carries it).
// Advisory only, labelled AI-GENERATED; it never changes a verdict.

export const REPORT_FORMATS: Array<{ format: string; label: string }> = [
  { format: "md", label: "Markdown" },
  { format: "html", label: "HTML" },
  { format: "json", label: "JSON" },
  { format: "pdf", label: "PDF (headless Chrome)" },
  { format: "docx", label: "DOCX (Word)" },
];

// saveReport downloads one export. A plain link would save the server's error
// message as if it were the report, so a failure throws instead.
export async function saveReport(path: string) {
  const r = await fetch(authedURL(path));
  if (!r.ok) {
    const text = await r.text();
    let why = text;
    try { why = (JSON.parse(text) as { error?: string }).error || text; } catch { /* not JSON: show it as it is */ }
    throw new Error(why || `the server answered ${r.status}`);
  }
  const name = /filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") ?? "")?.[1] ?? "zerqon-report";
  const url = URL.createObjectURL(await r.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

// ReportDownloads: one button per report format for a single scan/v2 task.
export function ReportDownloads({ scanId }: { scanId: string }) {
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const save = async (label: string, path: string) => {
    setBusy(label);
    setErr("");
    try {
      await saveReport(path);
    } catch (e) {
      setErr(`${label} was not downloaded: ${(e as Error).message}`);
    }
    setBusy("");
  };
  const all = [
    ...REPORT_FORMATS.map((f) => ({ label: f.label, path: `/api/scans/${scanId}/report?format=${f.format}` })),
    { label: "Bounty (per-scan)", path: `/api/scans/${scanId}/bounty` },
  ];
  return (
    <>
      <div className="pill-row" style={{ flexWrap: "wrap", gap: 8 }}>
        {all.map((f) => (
          <button key={f.label} type="button" className="b" disabled={busy !== ""} onClick={() => void save(f.label, f.path)}>
            {busy === f.label ? "Preparing…" : f.label}
          </button>
        ))}
      </div>
      {err && <p className="small" role="alert" style={{ color: "var(--crit)", marginTop: 8 }}>{err}</p>}
    </>
  );
}

type Narrative = {
  executive_summary: string;
  key_observations?: Array<{ title: string; detail: string }>;
  recommended_actions?: string[];
  risk_story?: string;
  model?: string;
};

// NarrativeCard: read the stored AI narrative, generate/regenerate it (one
// model pass over the merged case file) or clear it. The summary, key
// observations and actions ride inside every download for this scan.
export function NarrativeCard({ scanId, showDownloads = false }: { scanId: string; showDownloads?: boolean }) {
  const [narrative, setNarrative] = useState<Narrative | null>(null);
  const [checked, setChecked] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    setChecked(false);
    setNarrative(null);
    setErr("");
    fetch(authedURL(`/api/scans/${scanId}/report/narrative`))
      .then((r) => (r.ok ? r.json() : null))
      .then((j) => {
        setChecked(true);
        setNarrative(j?.narrative ?? null);
      })
      .catch(() => setChecked(true));
  }, [scanId]);

  const generate = async () => {
    setBusy(true);
    setErr("");
    try {
      // The server's CSRF guard 415s any POST without an application/json
      // content type - even a bodyless one (same rule the shared req()
      // helper enforces; this card just bypassed it).
      const r = await fetch(authedURL(`/api/scans/${scanId}/report/narrative`), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      if (!r.ok) throw new Error(`${r.status}: ${await r.text()}`);
      setNarrative(await r.json());
    } catch (e) {
      setErr(String((e as Error).message || e));
    }
    setBusy(false);
  };

  const clear = async () => {
    setBusy(true);
    try {
      await fetch(authedURL(`/api/scans/${scanId}/report/narrative`), { method: "DELETE" });
      setNarrative(null);
    } catch (e) {
      setErr(String((e as Error).message || e));
    }
    setBusy(false);
  };

  return (
    <div className="panel panel-pad" style={{ marginTop: 12 }}>
      {showDownloads && (
        <div style={{ marginBottom: 10 }}>
          <ReportDownloads scanId={scanId} />
        </div>
      )}
      <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
        <b className="small">AI narrative</b>
        <button className="b sm main" disabled={busy} onClick={() => void generate()}>
          {busy ? "Generating..." : narrative ? "Regenerate" : "Generate AI report narrative"}
        </button>
        {narrative && (
          <button className="b sm" disabled={busy} onClick={() => void clear()}>Clear</button>
        )}
        <span className="muted small">
          One model pass over this scan's findings (autonomous engine, chat drafts and v1 modules) - the summary, observations and
          actions ride inside every download, labelled AI-GENERATED. It never changes a verdict.
        </span>
      </div>
      {err && <p className="small" style={{ color: "var(--err, #e5534b)", marginTop: 8 }}>{err}</p>}
      {checked && !narrative && !err && (
        <p className="muted small" style={{ margin: "8px 0 0" }}>No narrative yet - generate one, or download the evidence-only report.</p>
      )}
      {narrative && (
        <div style={{ marginTop: 10, whiteSpace: "pre-wrap" }} className="small">
          <b>{narrative.executive_summary}</b>
          {(narrative.key_observations ?? []).length > 0 && (
            <ul style={{ margin: "8px 0 0", paddingLeft: 20 }}>
              {(narrative.key_observations ?? []).map((o, i) => (
                <li key={i}><b>{o.title}</b> - {o.detail}</li>
              ))}
            </ul>
          )}
          {(narrative.recommended_actions ?? []).length > 0 && (
            <ol style={{ margin: "8px 0 0", paddingLeft: 20 }}>
              {(narrative.recommended_actions ?? []).map((a, i) => <li key={i}>{a}</li>)}
            </ol>
          )}
          {narrative.risk_story && <p style={{ margin: "8px 0 0" }}>{narrative.risk_story}</p>}
          {narrative.model && <p className="muted small mono" style={{ margin: "8px 0 0" }}>model: {narrative.model}</p>}
        </div>
      )}
    </div>
  );
}

// ReportDrawer: the right-side overlay form for screens that are not the
// Export tab (Autonomous campaign, Surface workflow). Same card + downloads.
export function ReportDrawer(props: { scanId: string; title?: string; onClose: () => void }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") props.onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [props]);

  return (
    <div className="scrape-drawer-overlay" onClick={props.onClose} role="presentation">
      <div className="drawer" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-label="Report">
        <div className="drawer-head">
          <div className="meta">
            <b className="small">{props.title ?? "Report"}</b>
            <span className="muted small mono">scan {props.scanId.slice(0, 8)}</span>
            <button className="b sm" style={{ marginLeft: "auto" }} onClick={props.onClose}>close</button>
          </div>
          <p className="muted small" style={{ margin: "6px 0 0" }}>
            The report merges v1 findings, chat drafts and the v2 campaign's evidence store. Downloads carry the stored AI narrative.
          </p>
        </div>
        <div className="drawer-body">
          <ReportDownloads scanId={props.scanId} />
          <NarrativeCard scanId={props.scanId} />
        </div>
      </div>
    </div>
  );
}
