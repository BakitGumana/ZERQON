import { useEffect, useState } from "react";
import { api, type Note } from "../api";
import { Skeleton } from "../components/skeleton";

// Notebook screen (Session 6): the workspace-wide hunter's notebook —
// notes that survive scan deletion and feed the workspace bounty export
// ("Notes from the assessment"). Per-finding notes stay on the Findings
// screen; this is the program-level narrative: scope agreements, verify
// status, context the program owner gave you.
export function NotebookScreen(props: { workspaceId: string | null; workspaceName?: string }) {
  const [notes, setNotes] = useState<Note[] | null>(null);
  const [draft, setDraft] = useState("");
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!props.workspaceId) {
      setNotes(null);
      return;
    }
    setNotes(null);
    api.workspaceNotes(props.workspaceId).then(setNotes).catch(() => setNotes([]));
  }, [props.workspaceId]);

  const add = async () => {
    if (!props.workspaceId || !draft.trim()) return;
    setSaving(true);
    setErr("");
    try {
      await api.addWorkspaceNote(props.workspaceId, draft.trim());
      setDraft("");
      setNotes(await api.workspaceNotes(props.workspaceId));
    } catch (e) {
      setErr(String(e));
    } finally {
      setSaving(false);
    }
  };

  const remove = async (id: string) => {
    try {
      await api.deleteNote(id);
      setNotes((n) => (n ?? []).filter((x) => x.id !== id));
    } catch (e) {
      setErr(String(e));
    }
  };

  if (!props.workspaceId) {
    return (
      <>
        <h2 className="sect">Notebook</h2>
        <div className="panel soon"><p><b>No workspace active.</b></p>
          <p className="muted">Pick a workspace in the sidebar — notes belong to a program, not a scan.</p></div>
      </>
    );
  }

  return (
    <>
      <h2 className="sect">Notebook</h2>
      <p className="muted small" style={{ marginBottom: 14 }}>
        workspace-level notes for <span className="mono">{props.workspaceName ?? props.workspaceId}</span> — these are
        included in the workspace bounty export under <i>Notes from the assessment</i>, and survive scan deletion.
      </p>

      <div className="panel panel-pad" style={{ marginBottom: 16 }}>
        <textarea
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); void add(); } }}
          placeholder="verified the login-bypass with the program owner on 11/17 — they want it reported as one combined submission…"
          rows={3}
          style={{ width: "100%", marginBottom: 8 }}
        />
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <button className="btn-primary" disabled={saving || !draft.trim()} onClick={() => void add()}>
            {saving ? "Saving…" : "Add note"}
          </button>
          <span className="muted small">Ctrl+Enter to save</span>
        </div>
        {err && <div className="mono small" style={{ color: "var(--crit)", marginTop: 6 }}>{err}</div>}
      </div>

      {notes === null ? (
        <Skeleton lines={3} />
      ) : notes.length === 0 ? (
        <div className="panel soon"><p><b>Empty notebook.</b></p>
          <p className="muted">Anything worth telling the triager that isn't a finding goes here.</p></div>
      ) : (
        <div className="lgrid">
          {notes.map((n) => (
            <div key={n.id} className="lcard">
              <div className="mono small muted" style={{ marginBottom: 6 }}>
                {n.created_at ? new Date(n.created_at).toLocaleString() : ""}
              </div>
              <div style={{ whiteSpace: "pre-wrap", fontSize: 13 }}>{n.body}</div>
              <button className="btn-stop" style={{ marginTop: 10 }} onClick={() => void remove(n.id)}>Delete</button>
            </div>
          ))}
        </div>
      )}
    </>
  );
}
