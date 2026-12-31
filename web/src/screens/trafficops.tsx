import { useCallback, useEffect, useRef, useState } from "react";
import { useErrorToast } from "../components/toast";
import { confirmDelete } from "../components/confirm";
import { useKept } from "../hooks/useKept";
import { api, type RewriteRule } from "../api";

// Traffic operations (governance D1-D3): replay rewrite rules (CRUD),
// HAR import from the operator's browser, and the retention sweeper's
// manual prune. Rendered beneath the traffic list on the Traffic screen.

const ACTIONS: RewriteRule["action"][] = ["set-header", "remove-header", "rewrite-path", "replace-body", "delay", "drop"];

function actionHint(a: RewriteRule["action"]): string {
  switch (a) {
    case "set-header": return "header + value";
    case "remove-header": return "header";
    case "rewrite-path": return "find → replace (path)";
    case "replace-body": return "find → replace (body)";
    case "delay": return "value = milliseconds (≤60000)";
    case "drop": return "refuse the replay outright";
  }
}

export function TrafficOpsSection() {
  const [rules, setRules] = useState<RewriteRule[] | null>(null);
  const [err, setErr] = useState("");
  useErrorToast(err);
  const [busy, setBusy] = useState("");
  // create form
  const [name, setName] = useKept("rewrites.name", "");
  const [action, setAction] = useKept<RewriteRule["action"]>("rewrites.action", "set-header");
  const [header, setHeader] = useKept("rewrites.header", "");
  const [value, setValue] = useKept("rewrites.value", "");
  const [find, setFind] = useKept("rewrites.find", "");
  const [replace, setReplace] = useKept("rewrites.replace", "");
  const [matchPath, setMatchPath] = useKept("rewrites.matchPath", "");
  // HAR import
  const fileRef = useRef<HTMLInputElement>(null);
  const [importNote, setImportNote] = useState("");
  // retention
  const [pruneNote, setPruneNote] = useState("");

  const load = useCallback(async () => {
    try {
      setRules(await api.rewrites());
    } catch (e) {
      if (!String(e).includes("503")) setErr(String(e));
    }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const create = async () => {
    setBusy("create"); setErr("");
    try {
      await api.createRewrite({
        name: name.trim(), action, enabled: false,
        match_path: matchPath.trim(),
        header: header.trim(), value: value.trim(),
        find: find, replace: replace,
      });
      setName(""); setHeader(""); setValue(""); setFind(""); setReplace(""); setMatchPath("");
      await load();
    } catch (e) { setErr(String(e).replace(/^\d+: /, "")); }
    finally { setBusy(""); }
  };

  const toggle = async (r: RewriteRule) => {
    setBusy(r.id); setErr("");
    try { await api.updateRewrite(r.id, { ...r, enabled: !r.enabled }); await load(); }
    catch (e) { setErr(String(e)); }
    finally { setBusy(""); }
  };

  const remove = async (id: string) => {
    if (!(await confirmDelete("Delete this rewrite rule?"))) return;
    setBusy(id); setErr("");
    try { await api.deleteRewrite(id); await load(); }
    catch (e) { setErr(String(e)); }
    finally { setBusy(""); }
  };

  const importHAR = async (file: File) => {
    setBusy("har"); setImportNote(""); setErr("");
    try {
      const text = await file.text();
      const res = await api.importHAR("", text);
      setImportNote(`imported ${res.imported} exchange(s)${res.skipped ? `, skipped ${res.skipped}` : ""}`);
      await api.pruneTraffic().catch(() => undefined); // no-op while retention is off
    } catch (e) { setErr(String(e).replace(/^\d+: /, "")); }
    finally { setBusy(""); }
  };

  const prune = async () => {
    if (!(await confirmDelete("Delete old captured traffic?", "Everything older than the retention limit is deleted. This cannot be undone."))) return;
    setBusy("prune"); setPruneNote(""); setErr("");
    try {
      const res = await api.pruneTraffic();
      setPruneNote(`pruned ${res.removed} exchange(s) older than ${res.retention_days} day(s)`);
    } catch (e) {
      const msg = String(e).replace(/^\d+: /, "");
      setPruneNote(msg.includes("retention is off") ? "retention is off - set ZERQON_TRAFFIC_RETENTION_DAYS" : msg);
    }
    finally { setBusy(""); }
  };

  const needs = action === "set-header" || action === "remove-header" ? "header"
    : action === "delay" || action === "drop" ? "delay"
    : "find";

  return (
    <>
      <div className="panel panel-pad">
        <h3>Replay rewrite rules</h3>
        <p className="muted small">
          Operator-authored tampering for the Repeater and the workers' replay tool: every matching
          rule is applied, in order, and the replay reports what ran. Rules are created <b>disabled</b> -
          enabling is deliberate. Agents never see this API; they receive the enabled rules as data.
        </p>
        <div className="grid" style={{ gridTemplateColumns: "180px 150px 1fr 150px auto", gap: 8, alignItems: "end" }}>
          <label className="muted small">name
            <input value={name} onChange={(e) => setName(e.target.value)} style={{ width: "100%" }} placeholder="swap token" />
          </label>
          <label className="muted small">action
            <select value={action} onChange={(e) => setAction(e.target.value as RewriteRule["action"])} style={{ width: "100%" }}>
              {ACTIONS.map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
          </label>
          <label className="muted small">match path (substring, optional)
            <input className="mono" value={matchPath} onChange={(e) => setMatchPath(e.target.value)} style={{ width: "100%" }} placeholder="/api/protected" />
          </label>
          <label className="muted small">{needs === "header" ? "header" : needs === "delay" ? "delay ms" : "find"}
            {needs === "header" && <input className="mono" value={header} onChange={(e) => setHeader(e.target.value)} style={{ width: "100%" }} placeholder="Authorization" />}
            {needs === "delay" && <input className="mono" value={value} onChange={(e) => setValue(e.target.value)} style={{ width: "100%" }} placeholder="500" />}
            {needs === "find" && <input className="mono" value={find} onChange={(e) => setFind(e.target.value)} style={{ width: "100%" }} placeholder="/v1/" />}
          </label>
          <button className="primary" disabled={busy !== "" || !name.trim()} onClick={create}>Add rule</button>
        </div>
        <p className="muted small" style={{ marginTop: 4 }}>
          {actionHint(action)}
          {(action === "set-header" || action === "replace-body" || action === "rewrite-path") && (
            <> · {(action === "set-header") ? (
              <input className="mono" value={value} onChange={(e) => setValue(e.target.value)} placeholder="Bearer …" style={{ width: 260 }} />
            ) : (
              <span className="mono">
                <input value={replace} onChange={(e) => setReplace(e.target.value)} placeholder="replace with" style={{ width: 200 }} />
              </span>
            )}</>
          )}
        </p>
        {err && <p className="chip err" style={{ display: "inline-block" }}>{err}</p>}
        {rules !== null && rules.length > 0 && (
          <div style={{ overflowX: "auto", marginTop: 8 }}>
            <table style={{ width: "100%" }}>
              <thead><tr><th></th><th>match</th><th></th><th style={{ textAlign: "right" }}></th></tr></thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <span className={`chip ${r.enabled ? "ok" : ""}`}>{r.enabled ? "enabled" : "off"}</span>{" "}
                      <b>{r.name}</b> <span className="chip">{r.action}</span>
                      {r.header && <span className="mono small muted"> {r.header}{r.value ? `: ${r.value}` : ""}</span>}
                      {r.find && <span className="mono small muted"> {r.find} → {r.replace}</span>}
                      {r.value && r.action === "delay" && <span className="mono small muted"> +{r.value}ms</span>}
                    </td>
                    <td className="mono small muted">{[r.match_host, r.match_path, r.match_body].filter(Boolean).join(" · ") || "any"}</td>
                    <td>
                      <button className="btn-back small" disabled={busy === r.id} onClick={() => void toggle(r)}>{r.enabled ? "disable" : "enable"}</button>{" "}
                      <button className="btn-back small danger" disabled={busy === r.id} onClick={() => void remove(r.id)}>delete</button>
                    </td>
                    <td></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {rules !== null && rules.length === 0 && <p className="muted small">No rewrite rules yet - replays go out exactly as captured.</p>}
      </div>

      <div className="panel panel-pad">
        <h3>Import HAR</h3>
        <p className="muted small">
          A HAR 1.2 file captured in your own browser (devtools → Network → export) lands here as
          regular traffic - the evidence binder, replay and the workers' tools all read it. Logged-in
          sessions without a login flow.
        </p>
        <input
          ref={fileRef}
          type="file"
          accept=".har,.json,application/json"
          style={{ display: "none" }}
          onChange={(e) => { const f = e.target.files?.[0]; if (f) void importHAR(f); e.target.value = ""; }}
        />
        <button className="btn-back" disabled={busy === "har"} onClick={() => fileRef.current?.click()}>
          {busy === "har" ? "importing…" : "Choose .har file…"}
        </button>{" "}
        {importNote && <span className="small">{importNote}</span>}
      </div>

      <div className="panel panel-pad">
        <h3>Retention</h3>
        <p className="muted small">
          Captured traffic is sensitive and grows unbounded. <span className="mono">ZERQON_TRAFFIC_RETENTION_DAYS</span> sets
          the window (0 = keep forever); the sweeper runs hourly and never touches exchanges bound to
          evidence. This button runs the same pass now.
        </p>
        <button className="btn-back" disabled={busy === "prune"} onClick={() => void prune()}>
          {busy === "prune" ? "pruning…" : "Prune now"}
        </button>{" "}
        {pruneNote && <span className="small">{pruneNote}</span>}
      </div>
    </>
  );
}
