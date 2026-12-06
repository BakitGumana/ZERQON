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
      setTasks(list.tasks);
      setUnavailable(false);
      const id = selected || list.tasks[0]?.id || "";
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
    try {
      const res = await fetch(authedURL("/api/v2/tasks"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target, goal, mode: "safe" }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${await res.text()}`);
      setTarget("");
      setGoal("");
      await refresh();
    } catch (e) {
      setError(String(e));
    }
  };

  if (unavailable) {
    return (
      <div className="panel pad">
        <h2>Autonomous</h2>
        <p className="muted">The v2 engine requires PostgreSQL. Start it with <code>ZERQON_DB=postgres</code>.</p>
      </div>
    );
  }

  return (
    <div>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
        <h2>Autonomous</h2>
        <div className="row" style={{ gap: 8 }}>
          <input
            type="text"
            placeholder="https://target.example"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            style={{ minWidth: 260 }}
          />
          <input
            type="text"
            placeholder="goal (optional)"
            value={goal}
            onChange={(e) => setGoal(e.target.value)}
            style={{ minWidth: 220 }}
          />
          <button className="btn-primary" onClick={() => void create()} disabled={!target}>
            Queue task
          </button>
        </div>
      </div>
      {error && <p className="err small">{error}</p>}

      <div className="panel" style={{ marginTop: 14 }}>
        <table>
          <thead>
            <tr><th>TASK</th><th>TARGET</th><th>MODE</th><th>STATUS</th><th>CREATED</th></tr>
          </thead>
          <tbody>
            {tasks.map((t) => (
              <tr key={t.id} className={t.id === selected ? "row-hit on" : "row-hit"} onClick={() => setSelected(t.id)}>
                <td className="mono small">{t.id.slice(0, 8)}</td>
                <td className="mono">{t.target}</td>
                <td>{t.mode}</td>
                <td><span className={`chip ${t.status === "running" ? "info" : t.status === "done" ? "low" : ""}`}>{t.status}</span></td>
                <td className="muted small">{new Date(t.created_at).toLocaleString()}</td>
              </tr>
            ))}
            {tasks.length === 0 && (
              <tr><td colSpan={5} className="muted">No v2 tasks yet — queue one above.</td></tr>
            )}
          </tbody>
        </table>
      </div>

      {selected && overview && (
        <>
          <div className="stat-grid" style={{ marginTop: 14 }}>
            <div className="stat"><span className="label">GOALS</span><b>{overview.counts?.goals ?? 0}</b></div>
            <div className="stat"><span className="label">OPEN</span><b>{overview.counts?.open_goals ?? 0}</b></div>
            <div className="stat"><span className="label">NODES</span><b>{overview.counts?.nodes ?? 0}</b></div>
            <div className="stat"><span className="label">ASSETS</span><b>{overview.counts?.assets ?? 0}</b></div>
            <div className="stat"><span className="label">TESTED</span><b>{overview.counts?.tested ?? 0}</b></div>
            <div className="stat"><span className="label">HYPOTHESES</span><b>{overview.counts?.hypotheses ?? 0}</b></div>
          </div>

          <div className="two-col" style={{ marginTop: 14, display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14 }}>
            <div className="panel">
              <h3>Worker traces</h3>
              {traces.map((t) => (
                <div key={t.id} className="small" style={{ borderBottom: "1px solid var(--glass-border)", padding: "6px 0" }}>
                  <span className="mono muted">{t.role}</span> <span className="chip info">{t.kind}</span>
                  {t.tool && <span className="mono"> {t.tool}</span>}
                  {t.payload && <div className="muted small mono" style={{ maxHeight: 80, overflow: "hidden" }}>{String(t.payload).slice(0, 220)}</div>}
                </div>
              ))}
              {traces.length === 0 && <p className="muted small">No traces yet.</p>}
            </div>
            <div>
              <div className="panel">
                <h3>Findings</h3>
                {findings.map((f) => (
                  <div key={f.id} className="small" style={{ padding: "4px 0" }}>
                    <span className={`chip ${f.severity === "high" || f.severity === "critical" ? "high" : "info"}`}>{f.severity}</span>{" "}
                    <span className={`badge ${f.verdict}`}>{f.verdict}</span> {f.title}
                  </div>
                ))}
                {findings.length === 0 && <p className="muted small">No findings yet.</p>}
              </div>
              <div className="panel" style={{ marginTop: 14 }}>
                <h3>Captured traffic</h3>
                {traffic.map((t) => (
                  <div key={t.id} className="small mono" style={{ padding: "3px 0" }}>
                    <span className="muted">{t.method}</span> <span className={t.status < 400 ? "ok" : "err"}>{t.status}</span> {t.url}
                  </div>
                ))}
                {traffic.length === 0 && <p className="muted small">No traffic captured yet.</p>}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
