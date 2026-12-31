import { useCallback, useEffect, useState } from "react";
import { useErrorToast } from "../components/toast";
import { confirmDelete } from "../components/confirm";
import { Menu } from "../components/frame";
import { useKept } from "../hooks/useKept";
import { api, type RewriteRule } from "../api";

// Rewrite rules: changes applied, in order, to every matching request the
// Repeater or the workers' replay tool sends. Agents never see this API; they
// receive the enabled rules as data. A new rule starts off.

const ACTIONS: Record<RewriteRule["action"], string> = {
  "set-header": "Set header",
  "remove-header": "Remove header",
  "rewrite-path": "Replace in path",
  "replace-body": "Replace in body",
  delay: "Delay",
  drop: "Block the request",
};

export function RewriteRules() {
  const [rules, setRules] = useState<RewriteRule[] | null>(null);
  const [err, setErr] = useState("");
  useErrorToast(err);
  const [busy, setBusy] = useState("");
  const [name, setName] = useKept("rewrites.name", "");
  const [action, setAction] = useKept<RewriteRule["action"]>("rewrites.action", "set-header");
  const [header, setHeader] = useKept("rewrites.header", "");
  const [value, setValue] = useKept("rewrites.value", "");
  const [find, setFind] = useKept("rewrites.find", "");
  const [replace, setReplace] = useKept("rewrites.replace", "");
  const [matchPath, setMatchPath] = useKept("rewrites.matchPath", "");

  const load = useCallback(async () => {
    try { setRules(await api.rewrites()); }
    catch (e) { setErr(String(e)); }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const act = async (id: string, run: () => Promise<unknown>) => {
    setBusy(id); setErr("");
    try { await run(); await load(); }
    catch (e) { setErr(String(e)); }
    finally { setBusy(""); }
  };

  const create = () => act("create", async () => {
    await api.createRewrite({
      name: name.trim(), action, enabled: false, match_path: matchPath.trim(),
      header: header.trim(), value: value.trim(), find, replace,
    });
    setName(""); setHeader(""); setValue(""); setFind(""); setReplace(""); setMatchPath("");
  });
  const remove = async (r: RewriteRule) => {
    if (await confirmDelete(`Delete the rule "${r.name}"?`)) await act(r.id, () => api.deleteRewrite(r.id));
  };

  const usesHeader = action === "set-header" || action === "remove-header";
  const usesFind = action === "rewrite-path" || action === "replace-body";

  return (
    <>
      <form className="card scr-form" onSubmit={(e) => { e.preventDefault(); void create(); }}>
        <label>Name<input value={name} onChange={(e) => setName(e.target.value)} placeholder="Swap token" /></label>
        <label>Only when the path contains<input className="mono" value={matchPath} onChange={(e) => setMatchPath(e.target.value)} placeholder="Any path" /></label>
        <label>Action
          <select value={action} onChange={(e) => setAction(e.target.value as RewriteRule["action"])}>
            {Object.entries(ACTIONS).map(([a, label]) => <option key={a} value={a}>{label}</option>)}
          </select>
        </label>
        {usesHeader && <label>Header<input className="mono" value={header} onChange={(e) => setHeader(e.target.value)} placeholder="Authorization" /></label>}
        {action === "set-header" && <label>Value<input className="mono" value={value} onChange={(e) => setValue(e.target.value)} placeholder="Bearer …" /></label>}
        {usesFind && <label>Find<input className="mono" value={find} onChange={(e) => setFind(e.target.value)} placeholder="/v1/" /></label>}
        {usesFind && <label>Replace with<input className="mono" value={replace} onChange={(e) => setReplace(e.target.value)} /></label>}
        {action === "delay" && <label>Milliseconds (60000 at most)<input className="mono" inputMode="numeric" value={value} onChange={(e) => setValue(e.target.value)} placeholder="500" /></label>}
        <div className="foot">
          <span className="muted">Applied to replays only. A new rule starts off.</span>
          <button type="submit" className="b main" disabled={busy !== "" || !name.trim()}>Add rule</button>
        </div>
      </form>

      <div className="card scr-table">
        <table>
          <thead><tr><th>Rule</th><th>Status</th><th>Does</th><th className="opt">Matches</th><th aria-label="Actions" /></tr></thead>
          <tbody>
            {(rules ?? []).map((r) => (
              <tr key={r.id}>
                <td>{r.name}</td>
                <td><span className={`chip ${r.enabled ? "ok" : ""}`}>{r.enabled ? "On" : "Off"}</span></td>
                <td className="wrap-anywhere">
                  {ACTIONS[r.action] ?? r.action}{" "}
                  <span className="mono muted">
                    {r.header && `${r.header}${r.value ? `: ${r.value}` : ""}`}
                    {r.find && `${r.find} → ${r.replace}`}
                    {r.action === "delay" && `${r.value} ms`}
                  </span>
                </td>
                <td className="opt mono muted wrap-anywhere">{[r.match_host, r.match_path, r.match_body].filter(Boolean).join(" · ") || "Everything"}</td>
                <td>
                  <div className="row-end">
                    <button type="button" className="b sm swap" disabled={busy === r.id} onClick={() => void act(r.id, () => api.updateRewrite(r.id, { ...r, enabled: !r.enabled }))}>
                      {r.enabled ? "Turn off" : "Turn on"}
                    </button>
                    <Menu about={r.name} items={[{ label: "Delete", danger: true, disabled: busy === r.id, onPick: () => void remove(r) }]} />
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {rules?.length === 0 && <p className="none">No rewrite rules. Replays go out exactly as captured.</p>}
        {rules === null && <p className="none">{err ? "The rules could not be loaded." : "Loading…"}</p>}
      </div>
    </>
  );
}
