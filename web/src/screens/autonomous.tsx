import { useCallback, useEffect, useState } from "react";
import { authedURL } from "../api";

// The Autonomous screen (phase 7): the v2 engine's task queue and its read
// surface — overview counts, worker traces, findings and captured traffic.
// It polls; the engine itself is event-driven server-side.

type V2Task = {
  id: string;
  target: string;
  goal: string;
  mode: string;
  status: string;
  created_at: string;
  tokens_used?: number;
  turns_used?: number;
};

type Overview = {
  counts?: {
    goals: number;
    open_goals: number;
    nodes: number;
    assets: number;
    tested: number;
    untested: number;
    hypotheses: number;
  };
  goals?: Array<{ id: string; title: string; status: string }>;
};

type Trace = { id: string; role: string; kind: string; tool: string; payload?: string };
type Finding = { id: string; title: string; severity: string; verdict: string; url?: string };
type TrafficRow = { id: string; method: string; url: string; status: number };

async function v2<T>(path: string): Promise<T> {
  const res = await fetch(authedURL(`/api/v2/${path}`), { headers: { Accept: "application/json" } });
  if (!res.ok) throw new Error(`v2 ${path}: HTTP ${res.status}`);
  return res.json() as Promise<T>;
}

function statusTone(status: string): string {
  if (status === "running") return "ok";
  if (status === "done" || status === "completed") return "low";
  if (status === "failed" || status === "cancelled") return "err";
  if (status === "queued" || status === "pending") return "warn";
  return "";
}

export function AutonomousScreen() {
  const [tasks, setTasks] = useState<V2Task[]>([]);
  const [selected, setSelected] = useState<string>("");
  const [overview, setOverview] = useState<Overview | null>(null);
  const [traces, setTraces] = useState<Trace[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [traffic, setTraffic] = useState<TrafficRow[]>([]);
  const [target, setTarget] = useState("");
  const [goal, setGoal] = useState("");
  const [error, setError] = useState("");
  const [unavailable, setUnavailable] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const list = await v2<{ tasks: V2Task[] }>("tasks?limit=50");
      setTasks(list.tasks ?? []);
      setUnavailable(false);
      const id = selected || list.tasks?.[0]?.id || "";
      if (!id) return;
      setSelected(id);
      const [ov, tr, fd, tf] = await Promise.all([
        v2<Overview>(`tasks/${id}/overview`),
        v2<{ traces: Trace[] }>(`tasks/${id}/traces?limit=25`),
        v2<{ findings: Finding[] }>(`tasks/${id}/findings`),
        v2<{ traffic: TrafficRow[] }>(`tasks/${id}/traffic?limit=25`),
      ]);
      setOverview(ov);
      setTraces(tr.traces ?? []);
      setFindings(fd.findings ?? []);
      setTraffic(tf.traffic ?? []);
    } catch (e) {
      if (String(e).includes("503")) setUnavailable(true);
      else setError(String(e));
    }
  }, [selected]);

  useEffect(() => {
    void refresh();
    const t = setInterval(() => void refresh(), 2000);
    return () => clearInterval(t);
  }, [refresh]);

  const create = async () => {
    setError("");
    if (!target.trim()) return;
    try {
      const res = await fetch(authedURL("/api/v2/tasks"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: target.trim(), goal, mode: "safe" }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${await res.text()}`);
      setTarget("");
      setGoal("");
      await refresh();
    } catch (e) {
      setError(String(e));
    }
  };

  const header = (
    <header className="page-head">
      <div>
        <h2>Autonomous</h2>
        <p className="muted small">
          Queue a task for the v2 engine, then watch the planner's graph, worker traces,
          evidence-grade findings and captured traffic in one place.
        </p>
      </div>
    </header>
  );

  if (unavailable) {
    return (
      <>
        {header}
        <div className="panel soon">
          <p><b>PostgreSQL is required for the v2 engine.</b></p>
          <p className="muted small" style={{ marginTop: 8 }}>
            Start the console with <span className="mono">ZERQON_DB=postgres</span>. The v1 scanner keeps
            working on SQLite; the autonomous engine uses the Postgres <span className="mono">engine</span> schema.
          </p>
        </div>
      </>
    );
  }

  const counts = overview?.counts;

  return (
    <>
      {header}

      {error && <div className="panel err mono small" style={{ marginBottom: 14 }}>{error}</div>}

      <div className="panel panel-pad" style={{ marginBottom: 16 }}>
        <div className="form-2" style={{ alignItems: "end" }}>
          <label className="set-card-label">
            Target
            <input
              type="text"
              placeholder="https://target.example"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") void create(); }}
            />
          </label>
          <label className="set-card-label">
            Goal <span className="muted">(optional)</span>
            <input
              type="text"
              placeholder="e.g. prove admin panel exposure"
              value={goal}
              onChange={(e) => setGoal(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") void create(); }}
            />
          </label>
        </div>
        <div className="queue-foot">
          <p className="muted small">
            The planner owns the todolist; leased workers execute inside the sandbox and write
            every fact, trace and finding back to the graph.
          </p>
          <button className="btn-primary" onClick={() => void create()} disabled={!target.trim()}>
            Queue task
          </button>
        </div>
      </div>

      <h2 className="sect">Tasks</h2>
      <div className="panel" style={{ marginBottom: 16 }}>
        <table>
          <thead>
            <tr><th>Task</th><th>Target</th><th>Mode</th><th>Status</th><th>Created</th></tr>
          </thead>
          <tbody>
            {tasks.map((t) => (
              <tr
                key={t.id}
                className={`clickable${t.id === selected ? " selected" : ""}`}
                onClick={() => setSelected(t.id)}
              >
                <td className="mono small">{t.id.slice(0, 8)}</td>
                <td className="mono wrap-anywhere">{t.target}</td>
                <td><span className="chip info">{t.mode}</span></td>
                <td><span className={`chip ${statusTone(t.status)}`}>{t.status}</span></td>
                <td className="muted small">{new Date(t.created_at).toLocaleString()}</td>
              </tr>
            ))}
            {tasks.length === 0 && (
              <tr>
                <td colSpan={5}>
                  <span className="empty-note">No v2 tasks yet — queue one above.</span>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {selected && overview && (
        <>
          <h2 className="sect">Overview</h2>
          <div className="stats">
            <div className="panel stat"><div className="label">Goals</div><div className="num">{counts?.goals ?? 0}</div></div>
            <div className="panel stat"><div className="label">Open goals</div><div className="num">{counts?.open_goals ?? 0}</div></div>
            <div className="panel stat"><div className="label">Nodes</div><div className="num">{counts?.nodes ?? 0}</div></div>
            <div className="panel stat"><div className="label">Assets</div><div className="num">{counts?.assets ?? 0}</div></div>
            <div className="panel stat"><div className="label">Tested</div><div className="num">{counts?.tested ?? 0}</div></div>
            <div className="panel stat"><div className="label">Hypotheses</div><div className="num">{counts?.hypotheses ?? 0}</div></div>
          </div>

          <div className="split-2" style={{ marginTop: 16 }}>
            <div className="panel">
              <div className="panel-pad" style={{ paddingBottom: 0 }}>
                <div className="panel-head">
                  <h3>Worker traces</h3>
                  <span className="mono muted small">{traces.length}</span>
                </div>
              </div>
              {traces.map((t) => (
                <div key={t.id} className="intel-row">
                  <div className="intel-main">
                    <span className="mono small muted">{t.role}</span>
                    <span className="chip info">{t.kind}</span>
                    {t.tool && <span className="mono small">{t.tool}</span>}
                  </div>
                  {t.payload && (
                    <div className="muted small mono" style={{ marginTop: 4, maxHeight: 48, overflow: "hidden" }}>
                      {String(t.payload).slice(0, 220)}
                    </div>
                  )}
                </div>
              ))}
              {traces.length === 0 && <p className="empty-note" style={{ padding: "0 16px 16px" }}>No traces yet.</p>}
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <div className="panel">
                <div className="panel-pad" style={{ paddingBottom: 0 }}>
                  <div className="panel-head">
                    <h3>Findings</h3>
                    <span className="mono muted small">{findings.length}</span>
                  </div>
                </div>
                {findings.map((f) => (
                  <div key={f.id} className="intel-row">
                    <div className="intel-main">
                      <span className={`chip ${f.severity === "critical" ? "crit" : f.severity === "high" ? "high" : f.severity === "medium" ? "med" : f.severity === "low" ? "low" : "info"}`}>
                        {f.severity}
                      </span>
                      <span className={`badge ${f.verdict}`}>{f.verdict}</span>
                      <span className="intel-value">{f.title}</span>
                    </div>
                    {f.url && <div className="mono small muted" style={{ marginTop: 3 }}>{f.url}</div>}
                  </div>
                ))}
                {findings.length === 0 && <p className="empty-note" style={{ padding: "0 16px 16px" }}>No findings yet.</p>}
              </div>

              <div className="panel">
                <div className="panel-pad" style={{ paddingBottom: 0 }}>
                  <div className="panel-head">
                    <h3>Captured traffic</h3>
                    <span className="mono muted small">{traffic.length}</span>
                  </div>
                </div>
                {traffic.map((t) => (
                  <div key={t.id} className="intel-row">
                    <div className="intel-main">
                      <span className="mono small muted">{t.method}</span>
                      <span className="mono small" style={{ color: t.status < 400 ? "var(--ok)" : "var(--crit)" }}>{t.status}</span>
                      <span className="intel-value mono small">{t.url}</span>
                    </div>
                  </div>
                ))}
                {traffic.length === 0 && <p className="empty-note" style={{ padding: "0 16px 16px" }}>No traffic captured yet.</p>}
              </div>
            </div>
          </div>
        </>
      )}

      {selected && !overview && <p className="muted small">Loading the task read model…</p>}
    </>
  );
}
