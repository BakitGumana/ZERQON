import { useCallback, useEffect, useState } from "react";
import { useErrorToast } from "../components/toast";
import { confirmDelete } from "../components/confirm";
import { useKept } from "../hooks/useKept";
import { api, type BuiltInRule, type InterceptRule, type PendingApproval } from "../api";

// Interception screens (gap-closure G1.1): the operator's side of the policy
// pipeline. Rules decide allow/deny/ask per tool call (string / regex /
// argv-prefix, denylist semantics live server-side); Approvals is the queue
// of ask-matches waiting on a human decision. Both are v2 endpoints - they
// need PostgreSQL.

const KINDS: Array<{ k: InterceptRule["kind"]; label: string; hint: string }> = [
  { k: "string", label: "string", hint: "substring match on the rendered call" },
  { k: "regex", label: "regex", hint: "regexp match on the rendered call" },
  { k: "argv", label: "argv", hint: `JSON array of 1-8 tokens; matches only a single simple command's prefix (["nmap"] → nmap *)` },
];

const ACTIONS: Array<{ a: InterceptRule["action"]; label: string }> = [
  { a: "allow", label: "allow - run without asking" },
  { a: "deny", label: "deny - always refuse" },
  { a: "ask", label: "ask - hold for operator approval" },
];

function argvPreview(pattern: string): string {
  try {
    const toks = JSON.parse(pattern) as string[];
    if (Array.isArray(toks) && toks.length > 0) return toks[0] + (toks.length > 1 ? " …" : " *");
  } catch { /* not argv - no preview */ }
  return "";
}

function RuleBadges({ rule }: { rule: InterceptRule }) {
  return (
    <>
      <span className="chip">{rule.kind}</span>
      <span className={`chip ${rule.action === "allow" ? "ok" : rule.action === "deny" ? "err" : "warn"}`}>
        {rule.action}
      </span>
      {!rule.enabled && <span className="chip">off</span>}
    </>
  );
}

export function InterceptRulesScreen() {
  const [rules, setRules] = useState<InterceptRule[] | null>(null);
  const [defaults, setDefaults] = useState<BuiltInRule[] | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [error, setError] = useState("");
  useErrorToast(error);
  const [kind, setKind] = useKept<InterceptRule["kind"]>("rules.kind", "string");
  const [pattern, setPattern] = useKept("rules.pattern", "");
  const [action, setAction] = useKept<InterceptRule["action"]>("rules.action", "ask");

  const load = useCallback(async () => {
    try {
      const [r, d] = await Promise.all([api.interceptRules(), api.interceptDefaults()]);
      setRules(r);
      setDefaults(d.asklist);
      setError("");
    } catch (e) {
      if (String(e).includes("503")) setUnavailable(true);
      else setError(String(e));
    }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const create = async () => {
    setError("");
    try {
      await api.createInterceptRule(kind, pattern.trim(), action);
      setPattern("");
      await load();
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    }
  };

  const toggle = async (r: InterceptRule) => {
    try {
      await api.updateInterceptRule(r.id, { ...r, enabled: !r.enabled });
      await load();
    } catch (e) { setError(String(e)); }
  };

  const remove = async (id: string) => {
    if (!(await confirmDelete("Delete this interception rule?"))) return;
    try {
      await api.deleteInterceptRule(id);
      await load();
    } catch (e) { setError(String(e)); }
  };

  if (unavailable) {
    return (
      <div className="panel">
        <p><b>Interception rules need the v2 engine (PostgreSQL).</b></p>
        <p className="muted small">Start the console with <span className="mono">ZERQON_DB=postgres</span>; the double-click launcher does this automatically.</p>
      </div>
    );
  }

  const kindHint = KINDS.find((x) => x.k === kind)?.hint ?? "";

  return (
    <>
      <header className="page-head">
        <div>
          <h2>Interception rules</h2>
          <p className="muted small">
            Every agent tool call passes one pipeline; a matching rule allows it, refuses it,
            or holds it for your approval below. First match wins; a deny rule you write here
            always refuses (turbo never overrides it). Your rules are evaluated BEFORE the
            built-in asklist below, so a broad operator <span className="mono">allow</span> rule
            (for example <span className="mono">string: bash</span>) silently pre-empts the
            built-in asks for sqlmap, dalfox and the heavy tier. Keep allow rules narrow.
          </p>
        </div>
      </header>

      <div className="panel panel-pad">
        <h3>New rule</h3>
        <div className="grid" style={{ gridTemplateColumns: "120px 1fr 330px auto", gap: 8, alignItems: "end" }}>
          <label className="muted small">kind
            <select value={kind} onChange={(e) => setKind(e.target.value as InterceptRule["kind"])} style={{ width: "100%" }}>
              {KINDS.map((x) => <option key={x.k} value={x.k}>{x.label}</option>)}
            </select>
          </label>
          <label className="muted small">pattern
            <input className="mono" value={pattern} onChange={(e) => setPattern(e.target.value)}
              placeholder={kind === "argv" ? `["nmap","-sV"]` : "rm -rf"} style={{ width: "100%" }} />
          </label>
          <label className="muted small">action
            <select value={action} onChange={(e) => setAction(e.target.value as InterceptRule["action"])} style={{ width: "100%" }}>
              {ACTIONS.map((x) => <option key={x.a} value={x.a}>{x.label}</option>)}
            </select>
          </label>
          <button className="primary" disabled={!pattern.trim()} onClick={create}>Add rule</button>
        </div>
        <p className="muted small">{kindHint}{kind === "argv" && argvPreview(pattern) && <> - matches commands starting with <span className="mono">{argvPreview(pattern)}</span></>}</p>
        {error && <p className="chip err" style={{ display: "inline-block" }}>{error}</p>}
      </div>

      <div className="panel panel-pad">
        <h3>Rules {rules ? `(${rules.length})` : ""}</h3>
        {rules === null && <p className="muted small">loading…</p>}
        {rules !== null && rules.length === 0 && (
          <p className="muted small">No operator rules yet - the pipeline still gates every call with the code-owned asklist (sqlmap, dalfox, the heavy tier), the budget gate, the sandbox boundary, enforced egress and the untrusted frame.</p>
        )}
        {rules !== null && rules.length > 0 && (
          <div style={{ overflowX: "auto" }}>
            <table style={{ width: "100%" }}>
              <thead>
                <tr><th></th><th>pattern</th><th></th><th style={{ textAlign: "right" }}>actions</th></tr>
              </thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.id}>
                    <td><RuleBadges rule={r} /></td>
                    <td className="mono" style={{ wordBreak: "break-all" }}>{r.pattern}</td>
                    <td>
                      <button className="btn-back small" onClick={() => toggle(r)}>{r.enabled ? "disable" : "enable"}</button>{" "}
                      <button className="btn-back small danger" onClick={() => remove(r.id)}>delete</button>
                    </td>
                    <td className="muted small" style={{ textAlign: "right" }}>{r.created_at ? new Date(r.created_at).toLocaleString() : ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="panel panel-pad">
        <h3>Built-in asklist {defaults ? `(${defaults.length})` : ""} <span className="chip">read-only</span></h3>
        <p className="muted small">
          Code-owned ask rules appended after your rules. Without turbo each call blocks on the
          approval queue below; with turbo they are auto-accepted (attributed to turbo in the trace).
        </p>
        {defaults === null && <p className="muted small">loading…</p>}
        {defaults !== null && (
          <div style={{ overflowX: "auto" }}>
            <table style={{ width: "100%" }}>
              <thead>
                <tr><th>id</th><th>kind</th><th>pattern</th><th>action</th></tr>
              </thead>
              <tbody>
                {defaults.map((r) => (
                  <tr key={r.id}>
                    <td className="mono small">{r.id}</td>
                    <td><span className="chip">{r.kind}</span></td>
                    <td className="mono" style={{ wordBreak: "break-all" }}>{r.pattern}</td>
                    <td><span className="chip warn">{r.action}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}

const QUEUE_STATES = ["pending", "approved", "denied", "expired"] as const;
type QueueState = (typeof QUEUE_STATES)[number];

export function ApprovalsScreen() {
  const [state, setState] = useKept<QueueState>("approvals.state", "pending");
  const [items, setItems] = useState<PendingApproval[] | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  useErrorToast(error);

  const load = useCallback(async (s: QueueState) => {
    try {
      setItems(await api.approvals(s));
    } catch (e) {
      if (String(e).includes("503")) setUnavailable(true);
    }
  }, []);
  useEffect(() => { void load(state); }, [state, load]);
  // pending decisions can arrive while you look at the page
  useEffect(() => {
    if (state !== "pending") return;
    const t = setInterval(() => void load("pending"), 5000);
    return () => clearInterval(t);
  }, [state, load]);

  const decide = async (id: string, approve: boolean) => {
    setBusy(id);
    setError("");
    try {
      await api.decideApproval(id, approve);
      await load(state);
    } catch (e) {
      // already decided elsewhere → just refresh
      if (!String(e).includes("409")) setError(String(e).replace(/^\d+: /, ""));
      await load(state);
    } finally {
      setBusy("");
    }
  };

  if (unavailable) {
    return (
      <div className="panel panel-pad">
        <p><b>Approvals need the v2 engine (PostgreSQL).</b></p>
        <p className="muted small">Start the console with <span className="mono">ZERQON_DB=postgres</span>; the double-click launcher does this automatically.</p>
      </div>
    );
  }

  return (
    <>
      <header className="page-head">
        <div>
          <h2>Approval records</h2>
          <p className="muted small">
            Tool calls an <span className="mono">ask</span> rule held for a human. Approving lets the call run;
            denying attributes the refusal to you. Unanswered asks expire deny-closed (default 24h).
          </p>
        </div>
      </header>

      <div className="tabs" role="tablist" aria-label="Approval queue state">
        {QUEUE_STATES.map((s) => (
          <button
            key={s}
            type="button"
            role="tab"
            aria-selected={state === s}
            className={`tab ${state === s ? "active" : ""}`}
            onClick={() => setState(s)}
          >
            {s}
          </button>
        ))}
      </div>
      {error && <p className="chip err" style={{ display: "inline-block", marginBottom: 8 }}>{error}</p>}

      <div className="panel panel-pad">
        {items === null && <p className="muted small">loading…</p>}
        {items !== null && items.length === 0 && (
          <p className="muted small">
            {state === "pending"
              ? "Nothing waiting - held calls will appear here and the sidebar badge tracks this queue."
              : `No ${state} records.`}
          </p>
        )}
        {items !== null && items.length > 0 && (
          <div style={{ overflowX: "auto" }}>
            <table style={{ width: "100%" }}>
              <thead>
                <tr><th>requested</th><th>call</th><th>reason</th>{state === "pending" && <th style={{ textAlign: "right" }}>decision</th>}{state !== "pending" && <th>decided</th>}</tr>
              </thead>
              <tbody>
                {items.map((a) => (
                  <tr key={a.id}>
                    <td className="muted small">{a.created_at ? new Date(a.created_at).toLocaleString() : ""}</td>
                    <td>
                      <div><span className="chip">{a.tool}</span> {a.task_id && <span className="muted small mono">task {a.task_id.slice(0, 8)}</span>}</div>
                      <div className="mono small" style={{ wordBreak: "break-all", marginTop: 4 }}>
                        {a.rendered || (a.argv && a.argv.length > 0 ? a.argv.join(" ") : "")}
                      </div>
                      {a.argv && a.argv.length > 0 && a.rendered && (
                        <div className="muted small mono">argv: [{a.argv.map((t) => JSON.stringify(t)).join(", ")}]</div>
                      )}
                    </td>
                    <td className="small">{a.reason}</td>
                    {state === "pending" && (
                      <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                        <button className="primary" disabled={busy === a.id} onClick={() => decide(a.id, true)}>approve</button>{" "}
                        <button className="danger" disabled={busy === a.id} onClick={() => decide(a.id, false)}>deny</button>
                      </td>
                    )}
                    {state !== "pending" && (
                      <td className="muted small">
                        {a.decided_at ? new Date(a.decided_at).toLocaleString() : ""}{a.decided_by && <> · by <span className="mono">{a.decided_by}</span></>}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
