import { useCallback, useEffect, useState } from "react";
import { api, type AgentRegistry } from "../api";

// Agent registry (gap-closure G2.3): the engine's built-in agent cast and
// the standard tool catalog, read-only. Custom agents + per-agent prompts
// arrive with the chat stack (G4); the advisory AI loop stays on Agents ▸ Loop.

function riskChip(risk: string): string {
  if (risk === "destructive") return "chip err";
  if (risk === "write") return "chip warn";
  if (risk === "network") return "chip info";
  return "chip ok";
}

export function AgentRegistryScreen() {
  const [reg, setReg] = useState<AgentRegistry | null>(null);
  const [unavailable, setUnavailable] = useState(false);

  const load = useCallback(async () => {
    try {
      setReg(await api.agentRegistry());
    } catch (e) {
      if (String(e).includes("503")) setUnavailable(true);
    }
  }, []);
  useEffect(() => { void load(); }, [load]);

  if (unavailable) {
    return (
      <div className="panel">
        <p><b>The agent registry needs the v2 engine (PostgreSQL).</b></p>
        <p className="muted small">Start the console with <span className="mono">ZERQON_DB=postgres</span>; the double-click launcher does this automatically.</p>
      </div>
    );
  }

  return (
    <>
      <header className="page-head">
        <div>
          <h2>Agent registry</h2>
          <p className="muted small">
            The built-in cast the engine runs: one planner generates every intent, N workers claim and
            execute them through the policy pipeline. Tool counts reflect the standard catalog every agent shares.
          </p>
        </div>
      </header>

      <div className="panel" style={{ marginBottom: 12 }}>
        <h3>Agents {reg ? `(${reg.agents.length})` : ""}</h3>
        {reg === null && <p className="muted small">loading…</p>}
        {reg !== null && (
          <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(320px, 1fr))", gap: 10 }}>
            {reg.agents.map((a) => (
              <div key={a.key} className="panel" style={{ margin: 0, padding: "12px 14px" }}>
                <div>
                  <b>{a.name}</b> <span className="chip">{a.key}</span> <span className="chip ok">built-in</span>
                </div>
                <p className="muted small" style={{ margin: "6px 0" }}>{a.description}</p>
                <div style={{ display: "flex", gap: 6 }}>
                  <span className="chip">tools {a.tools}</span>
                  <span className="chip">sandbox-backed</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {reg !== null && (
        <div className="panel">
          <h3>Standard tools ({reg.tools.length})</h3>
          <div style={{ overflowX: "auto" }}>
            <table style={{ width: "100%" }}>
              <thead>
                <tr><th>tool</th><th>risk</th><th>runs</th></tr>
              </thead>
              <tbody>
                {reg.tools.map((t) => (
                  <tr key={t.name}>
                    <td className="mono small">{t.name}</td>
                    <td><span className={riskChip(t.risk)}>{t.risk}</span></td>
                    <td className="muted small">{t.in_process ? "in-process (gated)" : "sandbox container"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </>
  );
}
