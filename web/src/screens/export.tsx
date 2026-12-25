import { useEffect, useMemo, useState } from "react";
import { api, authedURL, reqText, type Note, type Scan } from "../api";
import { Select } from "../components/select";
import { Skeleton } from "../components/skeleton";

// Export screen (Session 6): every deliverable in one place.
//   Bounty - the WORKSPACE-level submission: latest completed scan per
//            target, asset context leading, workspace notes attached.
//            Rendered markdown preview + inline editing before download,
//            and it shows exactly which asset-context phrase was used.
//   Report - per-scan reports (md/html/json/pdf) for any completed scan.
//   Delta  - the markdown changelog between two scans (what's new,
//            resolved, changed) for monitoring engagements.
type Tab = "bounty" | "report" | "delta";

const BOUNTY_HINT = "one submission, every target - the version a bug-bounty program covering several assets receives";

export function ExportScreen(props: {
  workspaceId: string | null;
  workspaceName?: string;
  assetContext?: string;
  scans: Scan[];
}) {
  const [tab, setTab] = useState<Tab>("bounty");
  const scans = useMemo(() => props.scans.filter((s) => s.status === "completed"), [props.scans]);

  // ---- bounty tab state ----
  const [bounty, setBounty] = useState<string | null>(null);
  const [bountyLoading, setBountyLoading] = useState(false);
  const [bountyErr, setBountyErr] = useState("");
  const [editing, setEditing] = useState(false);
  const [edited, setEdited] = useState("");

  useEffect(() => {
    if (tab !== "bounty" || !props.workspaceId) return;
    if (scans.length === 0) {
      setBounty(null);
      setBountyErr("");
      setBountyLoading(false);
      return;
    }
    setBountyLoading(true);
    setBountyErr("");
    reqText(`/api/workspaces/${props.workspaceId}/bounty?preview=1`)
      .then((md) => { setBounty(md); setEdited(md); setEditing(false); })
      .catch((e) => {
        const raw = String(e.message || e);
        // 409 is the server's "no completed scans yet" answer: a state, not a fault
        setBountyErr(/^409/.test(raw) ? "no completed scans" : raw);
      })
      .finally(() => setBountyLoading(false));
  }, [tab, props.workspaceId, scans.length]);

  // ---- report tab state ----
  const [scanId, setScanId] = useState<string>(scans[0]?.id ?? "");
  useEffect(() => {
    if (!scans.some((s) => s.id === scanId)) setScanId(scans[0]?.id ?? "");
  }, [scans, scanId]);

  // ---- delta tab state ----
  const [baseId, setBaseId] = useState<string>(scans[0]?.id ?? "");
  const [againstId, setAgainstId] = useState<string>(scans[1]?.id ?? "");
  const [delta, setDelta] = useState<string | null>(null);
  const [deltaLoading, setDeltaLoading] = useState(false);
  const [deltaErr, setDeltaErr] = useState("");
  useEffect(() => {
    if (tab !== "delta" || !baseId || !againstId || baseId === againstId) {
      setDelta(null);
      return;
    }
    setDeltaLoading(true);
    setDeltaErr("");
    reqText(`/api/scans/${baseId}/compare?compare_to=${againstId}&format=md`)
      .then(setDelta)
      .catch((e) => setDeltaErr(String(e.message || e)))
      .finally(() => setDeltaLoading(false));
  }, [tab, baseId, againstId]);

  // download the (possibly edited) bounty as a client-side blob
  const downloadBounty = () => {
    const blob = new Blob([editing ? edited : bounty ?? ""], { type: "text/markdown;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "bounty-workspace.md";
    a.click();
    URL.revokeObjectURL(a.href);
  };

  if (!props.workspaceId) {
    return (
      <>
        <header className="page-head">
          <div>
            <h2>Export</h2>
            <p className="muted small">Deliverables are per workspace - pick a program in the sidebar.</p>
          </div>
        </header>
        <div className="panel soon"><p><b>No workspace active.</b></p>
          <p className="muted">Pick a workspace in the sidebar - exports are per-program.</p></div>
      </>
    );
  }

  return (
    <>
      <header className="page-head">
        <div>
          <h2>Export</h2>
          <p className="muted small">
            Deliverables for workspace <span className="mono">{props.workspaceName ?? props.workspaceId}</span> · {scans.length} completed scan{scans.length === 1 ? "" : "s"}.
            Pick a submission format, preview it, then download.
          </p>
        </div>
      </header>
      <div className="tabs" role="tablist" aria-label="Export format">
        {([["bounty", "Bounty", BOUNTY_HINT], ["report", "Report", "per-scan reports"], ["delta", "Delta", "what changed between two scans"]] as Array<[Tab, string, string]>).map(([k, label, hint]) => (
          <button
            key={k}
            type="button"
            role="tab"
            aria-selected={tab === k}
            className={`tab ${tab === k ? "active" : ""}`}
            onClick={() => setTab(k)}
            title={hint}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "bounty" && (
        <>
          <WorkspaceNotes workspaceId={props.workspaceId} />
          {props.assetContext ? (
            <p className="muted small" style={{ marginBottom: 10 }}>
              asset context used for impact phrasing: <span className="chip info mono">{props.assetContext}</span>
              {" "}- edit it on the <b>Workspaces</b> screen to change the narrative.
            </p>
          ) : (
            <p className="muted small" style={{ marginBottom: 10 }}>
              no asset context set on this workspace - the submission falls back to severity labels. Add one on the <b>Workspaces</b> screen to lead with what the target holds.
            </p>
          )}
          {bountyLoading && <Skeleton lines={8} />}
          {!bountyLoading && !bounty && (scans.length === 0 || bountyErr === "no completed scans") && (
            <div className="panel soon">
              <p><b>Nothing to submit yet.</b></p>
              <p className="muted">
                The workspace submission is built from completed scans. Run this workspace's target
                and this template fills itself from the verified findings, with the impact phrasing
                from the asset context above.
              </p>
            </div>
          )}
          {bountyErr && bountyErr !== "no completed scans" && <div className="panel err mono small">{bountyErr}</div>}
          {!bountyLoading && bounty && (
            <>
              <div style={{ display: "flex", gap: 8, marginBottom: 10, alignItems: "center" }}>
                <button className="btn-primary" onClick={downloadBounty}>Download .md</button>
                {editing ? (
                  <>
                    <button className="btn-curl" onClick={() => { setEdited(bounty); setEditing(false); }}>Revert</button>
                    <span className="muted small">editing - changes apply to the download</span>
                  </>
                ) : (
                  <button className="btn-curl" onClick={() => { setEditing(true); }}>Edit inline</button>
                )}
              </div>
              {editing ? (
                <textarea value={edited} onChange={(e) => setEdited(e.target.value)} rows={22}
                  style={{ width: "100%", fontFamily: "var(--mono, monospace)", fontSize: 12 }} />
              ) : (
                <div className="panel mono small" style={{ whiteSpace: "pre-wrap", maxHeight: 520, overflow: "auto" }}>{bounty}</div>
              )}
            </>
          )}
        </>
      )}

      {tab === "report" && (
        <>
          <div className="set-card-label" style={{ maxWidth: 420, marginBottom: 14 }}>
            Scan
            <Select value={scanId} onChange={setScanId} style={{ width: "100%" }}
              options={scans.map((s) => ({ value: s.id, label: `${s.target} - ${s.mode} - ${s.started_at ? new Date(s.started_at).toLocaleString() : s.id.slice(0, 8)}` }))} />
          </div>
          {scans.length === 0 ? (
            <div className="panel soon"><p><b>No completed scans in this workspace.</b></p></div>
          ) : (
            <>
              <div className="pill-row" style={{ flexWrap: "wrap", gap: 8 }}>
                <a className="btn-curl" href={authedURL(`/api/scans/${scanId}/report?format=md`)} download>Markdown</a>
                <a className="btn-curl" href={authedURL(`/api/scans/${scanId}/report?format=html`)} download>HTML</a>
                <a className="btn-curl" href={authedURL(`/api/scans/${scanId}/report?format=json`)} download>JSON</a>
                <a className="btn-curl" href={authedURL(`/api/scans/${scanId}/report?format=pdf`)} download>PDF (headless Chrome)</a>
                <a className="btn-curl" href={authedURL(`/api/scans/${scanId}/report?format=docx`)} download>DOCX (Word)</a>
                <a className="btn-curl" href={authedURL(`/api/scans/${scanId}/bounty`)} download>Bounty (per-scan)</a>
              </div>
              <NarrativeCard scanId={scanId} />
            </>
          )}
        </>
      )}

      {tab === "delta" && (
        <>
          <div style={{ display: "flex", gap: 12, marginBottom: 14, flexWrap: "wrap" }}>
            <div className="set-card-label" style={{ minWidth: 260 }}>
              Base scan
              <Select value={baseId} onChange={setBaseId} style={{ width: "100%" }}
                options={scans.map((s) => ({ value: s.id, label: `${s.target} - ${s.started_at ? new Date(s.started_at).toLocaleString() : s.id.slice(0, 8)}` }))} />
            </div>
            <div className="set-card-label" style={{ minWidth: 260 }}>
              Compared against
              <Select value={againstId} onChange={setAgainstId} style={{ width: "100%" }}
                options={scans.map((s) => ({ value: s.id, label: `${s.target} - ${s.started_at ? new Date(s.started_at).toLocaleString() : s.id.slice(0, 8)}` }))} />
            </div>
          </div>
          {baseId === againstId ? (
            <p className="muted small">pick two different scans - the delta is what's new, resolved and changed between them.</p>
          ) : deltaLoading ? (
            <Skeleton lines={5} />
          ) : deltaErr ? (
            <div className="panel err mono small">{deltaErr}</div>
          ) : delta ? (
            <div className="panel mono small" style={{ whiteSpace: "pre-wrap", maxHeight: 520, overflow: "auto" }}>{delta}</div>
          ) : null}
        </>
      )}
    </>
  );
}

/* ---------- workspace assessment notes (feed the bounty export) ---------- */

function WorkspaceNotes(props: { workspaceId: string | null }) {
  const [notes, setNotes] = useState<Note[] | null>(null);
  const [draft, setDraft] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!props.workspaceId) { setNotes([]); return; }
    api.workspaceNotes(props.workspaceId).then(setNotes).catch(() => setNotes([]));
  }, [props.workspaceId]);

  const add = async () => {
    if (!draft.trim() || !props.workspaceId) return;
    setSaving(true);
    try {
      await api.addWorkspaceNote(props.workspaceId, draft.trim());
      setNotes(await api.workspaceNotes(props.workspaceId));
      setDraft("");
    } finally {
      setSaving(false);
    }
  };

  const remove = async (id: string) => {
    if (!props.workspaceId) return;
    await api.deleteNote(id);
    setNotes((n) => (n ?? []).filter((x) => x.id !== id));
  };

  return (
    <div className="panel panel-pad" style={{ marginBottom: 14 }}>
      <p className="muted small" style={{ margin: "0 0 8px" }}>
        <b>Assessment notes</b> - these ride the bounty export as "Notes from the assessment"
        and survive scan deletion.
      </p>
      <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
        <input type="text" placeholder="note for the report (e.g. rate limit confirmed at /api/login)"
          value={draft} style={{ flex: 1, minWidth: 0 }}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter") void add(); }} />
        <button className="btn-primary" style={{ padding: "6px 16px", fontSize: 12 }} disabled={saving || !draft.trim()}
          onClick={() => void add()}>{saving ? "…" : "Add note"}</button>
      </div>
      {(notes ?? []).length === 0 ? (
        <p className="muted small" style={{ margin: 0 }}>No workspace notes yet.</p>
      ) : (
        (notes ?? []).map((n) => (
          <div key={n.id} className="panel" style={{ padding: "8px 12px", marginBottom: 6, background: "var(--glass-soft)" }}>
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <span className="muted small" style={{ flex: 1, overflowWrap: "anywhere" }}>{n.body}</span>
              <button className="btn-curl" style={{ padding: "1px 8px", fontSize: 11, flex: "none" }}
                onClick={() => void remove(n.id)}>delete</button>
            </div>
          </div>
        ))
      )}
    </div>
  );
}

// NarrativeCard: the AI report generator's control. Generate runs one
// model pass over the scan's case file (autonomous engine + chat drafts +
// v1 modules - they all land in the same findings table) and stores the
// result in the scan metadata, so every download above (md/html/pdf/docx)
// renders it without regenerating. Advisory only, labelled AI-GENERATED
// in every format; it never changes a verdict.
function NarrativeCard({ scanId }: { scanId: string }) {
  const [narrative, setNarrative] = useState<{ executive_summary: string; model?: string; recommended_actions?: string[] } | null>(null);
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
      const r = await fetch(authedURL(`/api/scans/${scanId}/report/narrative`), { method: "POST" });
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
      <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
        <b className="small">AI narrative</b>
        <button className="btn-primary small" disabled={busy} onClick={() => void generate()}>
          {busy ? "Generating..." : narrative ? "Regenerate" : "Generate AI report narrative"}
        </button>
        {narrative && (
          <button className="btn-back small" disabled={busy} onClick={() => void clear()}>Clear</button>
        )}
        <span className="muted small">
          One model pass over this scan's findings (autonomous engine, chat drafts and v1 modules) - the summary, observations and
          actions ride inside every download above, labelled AI-GENERATED. It never changes a verdict.
        </span>
      </div>
      {err && <p className="small" style={{ color: "var(--err, #e5534b)", marginTop: 8 }}>{err}</p>}
      {checked && !narrative && !err && (
        <p className="muted small" style={{ margin: "8px 0 0" }}>No narrative yet - generate one, or download the evidence-only report.</p>
      )}
      {narrative && (
        <div style={{ marginTop: 10, whiteSpace: "pre-wrap" }} className="small">
          <b>{narrative.executive_summary}</b>
          {(narrative.recommended_actions ?? []).length > 0 && (
            <ol style={{ margin: "8px 0 0", paddingLeft: 20 }}>
              {(narrative.recommended_actions ?? []).map((a, i) => <li key={i}>{a}</li>)}
            </ol>
          )}
        </div>
      )}
    </div>
  );
}
