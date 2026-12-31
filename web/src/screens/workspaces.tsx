import { useEffect, useState } from "react";
import { confirmDelete } from "../components/confirm";
import { useKept } from "../hooks/useKept";
import { api, type Scan, type Workspace } from "../api";
import { showToast, useErrorToast } from "../components/toast";

// Workspaces screen (Session 6): promoted from a Settings tab to a
// first-class screen. A workspace groups one program's scans; its
// asset-value context is the impact-economics input - chains, reports
// and bounty exports lead with what the target actually holds. Each
// card shows live counts (scans, notes, recon entries, third-party
// ecosystem hosts) and a "use" action that switches the whole console
// to that workspace.
export function WorkspacesScreen(props: {
  workspaces?: Workspace[];
  activeWs?: string;
  onWorkspace?: (id: string) => void;
  onWsChanged?: () => void;
}) {
  const [wss, setWss] = useState<Workspace[]>(props.workspaces ?? []);
  const [scans, setScans] = useState<Scan[]>([]);
  const [counts, setCounts] = useState<Record<string, { scans: number; notes: number; recon: number; eco: number }>>({});
  const [editing, setEditing] = useKept<string>("ws.editing", ""); // workspace id being edited
  const [name, setName] = useKept("ws.name", "");
  const [scopeDoc, setScopeDoc] = useKept("ws.scopeDoc", "");
  const [assetCtx, setAssetCtx] = useKept("ws.assetCtx", "");
  const [scopeAllow, setScopeAllow] = useKept("ws.scopeAllow", "");
  const [scopeDeny, setScopeDeny] = useKept("ws.scopeDeny", "");
  const [scopeSub, setScopeSub] = useKept("ws.scopeSub", false);
  const [scopeEnforce, setScopeEnforce] = useKept("ws.scopeEnforce", false);
  const [creating, setCreating] = useKept("ws.creating", false);
  const [err, setErr] = useState("");
  useErrorToast(err);
  const [wsErr, setWsErr] = useState(false);

  useEffect(() => {
    api.listWorkspaces().then(setWss).catch(() => { setWss([]); setWsErr(true); });
    api.listScans().then(setScans).catch(() => setScans([]));
  }, []);

  useEffect(() => {
    // per-workspace counts: scans come from the already-loaded list;
    // notes and recon come from their per-workspace endpoints.
    let cancelled = false;
    const load = async () => {
      const next: typeof counts = {};
      await Promise.all(
        wss.map(async (w) => {
          const [notes, recon] = await Promise.all([
            api.workspaceNotes(w.id).catch(() => []),
            api.workspaceRecon(w.id).catch(() => ({ recon: [], ecosystem: [] })),
          ]);
          if (cancelled) return;
          next[w.id] = {
            scans: scans.filter((s) => s.workspace_id === w.id).length,
            notes: (notes as unknown[]).length,
            recon: (recon.recon ?? []).length,
            eco: (recon.ecosystem ?? []).length,
          };
        }),
      );
      if (!cancelled) setCounts(next);
    };
    void load();
    return () => { cancelled = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wss, scans]);

  const reload = () => {
    api.listWorkspaces().then(setWss).catch(() => setWss([]));
    props.onWsChanged?.();
  };

  const startEdit = (w: Workspace) => {
    setEditing(w.id);
    setCreating(false);
    setName(w.name);
    setScopeDoc(w.scope_doc);
    setAssetCtx(w.asset_context);
    setScopeAllow(w.scope_allow ?? "");
    setScopeDeny(w.scope_deny ?? "");
    setScopeSub(w.scope_subdomains ?? false);
    setScopeEnforce(w.scope_enforce ?? false);
  };

  const blank = () => {
    setName(""); setScopeDoc(""); setAssetCtx("");
    setScopeAllow(""); setScopeDeny(""); setScopeSub(false); setScopeEnforce(false);
  };

  const save = async (id: string) => {
    setErr("");
    try {
      const body = {
        name: name.trim(),
        scope_doc: scopeDoc,
        asset_context: assetCtx,
        scope_allow: scopeAllow,
        scope_deny: scopeDeny,
        scope_subdomains: scopeSub,
        scope_enforce: scopeEnforce,
      };
      if (id === "new") {
        await api.createWorkspace(body);
      } else {
        await api.updateWorkspace(id, body);
      }
      setEditing("");
      setCreating(false);
      reload();
    } catch (e) {
      setErr(String(e));
    }
  };

  const remove = async (id: string) => {
    const name = wss.find((w) => w.id === id)?.name ?? "this workspace";
    if (!(await confirmDelete(`Delete the workspace "${name}"?`))) return;
    setErr("");
    try {
      await api.deleteWorkspace(id);
      reload();
    } catch (e) {
      setErr(String(e));
    }
  };

// ImportSection (v3 C11): paste an OpenAPI/Postman/HAR document - parsed,
// validated and stored; the agent's seeds regenerate from it every run.
function ImportSection(props: { wsID: string }) {
  const [format, setFormat] = useKept<"openapi" | "postman" | "har">(`ws.import.${props.wsID}.format`, "openapi");
  const [content, setContent] = useKept(`ws.import.${props.wsID}.content`, "");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState("");
  const [tmpls, setTmpls] = useState<Array<{ id: string; name: string; method: string; url: string }>>([]);
  const [tmplErr, setTmplErr] = useState(false);

  useEffect(() => {
    api.listTemplates(props.wsID).then((t) => setTmpls(t ?? [])).catch(() => { setTmplErr(true); });
  }, [props.wsID]);

  const doImport = async () => {
    if (!content.trim()) return;
    setBusy(true);
    try {
      const r = await api.importSpec(props.wsID, format, content);
      setResult(`imported ${r.imported} path(s)` + (r.auth_notes.length > 0 ? ` · auth headers found: ${r.auth_notes.join(", ")}` : ""));
      setContent("");
      showToast(`spec imported - ${r.imported} seed(s)`, "ok");
    } catch (e) {
      setResult(String(e));
    }
    setBusy(false);
  };

  return (
    <details>
      <summary className="muted small" style={{ cursor: "pointer" }}>Import spec (OpenAPI / Postman / HAR - seeds every agent run)</summary>
      <label className="set-card-label">
        Format
        <select value={format} onChange={(e) => setFormat(e.target.value as typeof format)}>
          <option value="openapi">OpenAPI (JSON)</option>
          <option value="postman">Postman collection (v2.1 JSON)</option>
          <option value="har">HAR capture</option>
        </select>
      </label>
      <label className="set-card-label">
        Document
        <textarea value={content} onChange={(e) => setContent(e.target.value)} rows={4}
          placeholder="paste the spec JSON here…" spellCheck={false} />
      </label>
      <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
        <button className="btn-primary" style={{ padding: "4px 12px", fontSize: 12 }} disabled={busy || !content.trim()} onClick={() => void doImport()}>
          Import
        </button>
        {result && <span className="muted small mono">{result}</span>}
      </div>
      {tmplErr && (
        <p className="muted small" style={{ marginTop: 4, color: "var(--crit)" }}>
          couldn't load saved templates -
          <button className="btn-curl" style={{ padding: "2px 8px", fontSize: 11 }} onClick={() => { window.location.reload(); }}>retry</button>
        </p>
      )}
      {tmpls.length > 0 && (
        <details>
          <summary className="muted small" style={{ cursor: "pointer" }}>
            Saved templates ({tmpls.length}) - seeded into every agent run
          </summary>
          <div className="ws-tmpl-list">
            {tmpls.map((t) => (
              <div key={t.id} className="ws-tmpl mono">
                <span className="ws-tmpl-method">{t.method}</span>
                <span className="ws-tmpl-name">{t.name || "capture"}</span>
                <span className="muted small">{t.url}</span>
              </div>
            ))}
          </div>
        </details>
      )}
    </details>
  );
}

  const wsEditForm = (id: string) => (
    <div className="ws-edit">
      <label className="set-card-label">
        Name
        <input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="Example workspace" />
      </label>
      <label className="set-card-label">
        Scope document
        <input type="text" value={scopeDoc} onChange={(e) => setScopeDoc(e.target.value)} placeholder="*.your-target.example + api.your-target.example (authorized)" />
      </label>
      <label className="set-card-label">
        Asset-value context (impact economics)
        <textarea
          value={assetCtx}
          onChange={(e) => setAssetCtx(e.target.value)}
          placeholder="fintech LMS holding 40,000 sample records"
          rows={2}
        />
        <span className="muted small">What the target holds - the engine phrases chain narratives, reports and bounty submissions against this.</span>
      </label>
      <details>
        <summary className="muted small" style={{ cursor: "pointer" }}>Scope enforcement (opt-in - confines the workspace's runs)</summary>
        <label className="set-card-label">
          In scope (comma-separated: your-target.example, *.your-target.example, your-target.example/api/*)
          <input type="text" value={scopeAllow} onChange={(e) => setScopeAllow(e.target.value)}
            placeholder="your-target.example, *.your-target.example" />
        </label>
        <label className="set-card-label">
          Out of scope (deny wins: /logout, /delete/*)
          <input type="text" value={scopeDeny} onChange={(e) => setScopeDeny(e.target.value)}
            placeholder="/logout, /delete/*" />
        </label>
        <label className="set-toggle">
          <input type="checkbox" checked={scopeSub} onChange={(e) => setScopeSub(e.target.checked)} />
          include subdomains of plain host entries
        </label>
        <label className="set-toggle">
          <input type="checkbox" checked={scopeEnforce} onChange={(e) => setScopeEnforce(e.target.checked)} />
          confine runs to this scope (prefills enforce_scope; DNS-pinned; default OFF)
        </label>
      </details>
      {id !== "new" && <ImportSection wsID={id} />}
      <div style={{ display: "flex", gap: 8 }}>
        <button className="btn-primary" onClick={() => void save(id)}>{id === "new" ? "Create" : "Save"}</button>
        <button className="btn-back" onClick={() => { setEditing(""); setCreating(false); }}>Cancel</button>
      </div>
    </div>
  );

  return (
    <>
      <header className="page-head">
        <div>
          <h2>Workspaces</h2>
          <p className="muted small">
            One workspace per program. The active workspace (pickable in the sidebar) drives the asset-value
            context used by impact economics, the monitoring baseline, and the workspace-wide inventory.
          </p>
        </div>
      </header>
      {err && <div className="panel err mono small">{err}</div>}
      {wsErr && (
        <div className="panel err mono small">
          couldn't load workspaces -
          <button className="btn-curl" style={{ padding: "2px 8px", fontSize: 11 }} onClick={() => void window.location.reload()}>retry</button>
        </div>
      )}
      <div className="lgrid">
        {wss.map((w) => {
          const c = counts[w.id] ?? { scans: 0, notes: 0, recon: 0, eco: 0 };
          const active = w.id === props.activeWs;
          return (
            <div key={w.id} className={`lcard ${active ? "ws-active" : ""}`}>
              {editing === w.id ? (
                wsEditForm(w.id)
              ) : (
                <>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
                    <b style={{ fontSize: 14 }}>{w.name}</b>
                    {w.id === "default" && <span className="chip info">default</span>}
                    {active && <span className="chip ok">active</span>}
                  </div>
                  <div className="ws-counts mono small muted">
                    {c.scans} scan{c.scans === 1 ? "" : "s"} · {c.notes} note{c.notes === 1 ? "" : "s"} · {c.recon} recon · {c.eco} third-party host{c.eco === 1 ? "" : "s"}
                  </div>
                  {w.asset_context ? (
                    <p className="ws-context mono small">{w.asset_context}</p>
                  ) : (
                    <p className="ws-context small muted">
                      No asset context yet - set it in Edit to rank findings by what an attacker would monetize.
                    </p>
                  )}
                  {w.scope_doc && <div className="mono small muted" style={{ marginBottom: 4 }}>scope: {w.scope_doc}</div>}
                  <div className="card-actions">
                    {!active && props.onWorkspace && (
                      <button className="btn-curl" onClick={() => props.onWorkspace!(w.id)}>Use</button>
                    )}
                    <button className="btn-curl" onClick={() => startEdit(w)}>Edit</button>
                    {w.id !== "default" && (
                      <button className="btn-stop" onClick={() => void remove(w.id)}>Delete</button>
                    )}
                  </div>
                </>
              )}
            </div>
          );
        })}
      </div>
      {creating ? (
        <div className="panel set-card" style={{ marginTop: 14, maxWidth: 560 }}>{wsEditForm("new")}</div>
      ) : (
        <button className="btn-secondary" style={{ marginTop: 14 }} onClick={() => { setCreating(true); setEditing(""); blank(); }}>
          + New workspace
        </button>
      )}
    </>
  );
}
