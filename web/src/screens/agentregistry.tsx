import { useCallback, useEffect, useState } from "react";
import { Help } from "../components/frame";
import { api, type AgentRegistryTiers } from "../api";
import { CapabilitiesList } from "../components/capabilities";
import { t } from "../i18n";

// Agent registry (gap-closure G2.3): the engine's built-in agent cast and
// the standard tool catalog, read-only. Custom agents + per-agent prompts
// arrive with the chat stack (G4); the advisory AI loop stays on Agents ▸ Loop.
//
// Strings ride the i18n tables (G5): this screen is the extraction pattern
// the rest of the console follows in the i18n sweep.

function riskChip(risk: string): string {
  if (risk === "destructive") return "chip err";
  if (risk === "write") return "chip warn";
  if (risk === "network") return "chip info";
  return "chip ok";
}

export function AgentRegistryScreen() {
  const [reg, setReg] = useState<AgentRegistryTiers | null>(null);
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
      <header className="scr-head">
        <h2>{t("agents.title")}</h2>
        <Help about={t("agents.title")}>{t("agents.subtitle")}</Help>
      </header>

      <div className="panel panel-pad" style={{ marginBottom: 12 }}>
        <h3>{t("agents.count")} {reg ? `(${reg.agents.length})` : ""}</h3>
        {reg === null && <p className="muted small">loading…</p>}
        {reg !== null && (
          <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(320px, 1fr))", gap: 10 }}>
            {reg.agents.map((a) => (
              <div key={a.key} className="panel" style={{ margin: 0, padding: "12px 14px" }}>
                <div>
                  <b>{a.name}</b> <span className="chip">{a.key}</span> <span className="chip ok">{t("agents.builtin")}</span>
                </div>
                <p className="muted small" style={{ margin: "6px 0" }}>{a.description}</p>
                <div style={{ display: "flex", gap: 6 }}>
                  <span className="chip">{t("agents.toolCount")} {a.tools}</span>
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
                {reg.tools.map((tool) => (
                  <tr key={tool.name}>
                    <td className="mono small">{tool.name}</td>
                    <td><span className={riskChip(tool.risk)}>{tool.risk}</span></td>
                    <td className="muted small">{tool.in_process ? "in-process (gated)" : "sandbox container"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {reg?.tiers && (
        <>
          <div className="panel panel-pad">
            <h3>What the chat AI can call ({reg.tiers.chat?.length ?? 0})</h3>
            <p className="muted small" style={{ marginTop: 0 }}>
              The HITL chat tier's registry - the exact set a chat turn registers, including the heavy
              tier when the heavy worker image is selected. Write and destructive tools surface an
              approval card before they run.
            </p>
            <CapabilitiesList tools={reg.tiers.chat ?? []} />
          </div>
          <div className="panel panel-pad">
            <h3>What an autonomous campaign can call ({reg.tiers.autonomous?.length ?? 0})</h3>
            <p className="muted small" style={{ marginTop: 0 }}>
              The engine tier's registry: the offensive toolkit the exploiter pass drives through the
              same pipeline, sandboxed for command-shaped tools.
            </p>
            <CapabilitiesList tools={reg.tiers.autonomous ?? []} />
          </div>
        </>
      )}
    </>
  );
}
