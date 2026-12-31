import { useCallback, useEffect, useState } from "react";
import { Help, Tabs } from "../components/frame";
import { useErrorToast } from "../components/toast";
import { useKept } from "../hooks/useKept";
import { api, type AgentRegistryTiers, type ToolCapability } from "../api";
import { CapabilitiesList } from "../components/capabilities";
import { t } from "../i18n";

// Agent registry (gap-closure G2.3): the engine's built-in agent cast and
// the standard tool catalog, read-only. Custom agents + per-agent prompts
// arrive with the chat stack (G4). The standalone AI-loop screen was retired
// in favor of the v2 Autonomous campaign; the AI analyst still runs an
// on-scan agent pass.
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
  const [err, setErr] = useState("");
  useErrorToast(err);
  const [tab, setTab] = useKept<"agents" | "tools" | "chat" | "autonomous">("registry.tab", "agents");
  const [q, setQ] = useKept("registry.q", "");

  const load = useCallback(async () => {
    try {
      setReg(await api.agentRegistry());
    } catch (e) {
      if (String(e).includes("503")) setUnavailable(true);
      else setErr(String(e));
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

  const has = (...words: string[]) => words.join(" ").toLowerCase().includes(q.trim().toLowerCase());
  const agents = (reg?.agents ?? []).filter((a) => has(a.name, a.key, a.description));
  const tools = (reg?.tools ?? []).filter((x) => has(x.name, x.risk));
  const tier = (list?: ToolCapability[]) => (list ?? []).filter((x) => has(x.name, x.risk, x.summary));
  const chat = tier(reg?.tiers?.chat);
  const autonomous = tier(reg?.tiers?.autonomous);
  const shown = { agents, tools, chat, autonomous }[tab];

  return (
    <div className="scr">
      <header className="scr-head">
        <h2>{t("agents.title")}</h2>
        <Help about={t("agents.title")}>{t("agents.subtitle")}</Help>
      </header>
      <div className="scr-filter">
        <Tabs label="Registry" active={tab} onPick={setTab}
          tabs={[
            { key: "agents", label: t("agents.count"), count: agents.length },
            { key: "tools", label: "Standard tools", count: tools.length },
            ...(reg?.tiers ? [
              { key: "chat" as const, label: "Chat can call", count: chat.length },
              { key: "autonomous" as const, label: "A campaign can call", count: autonomous.length },
            ] : []),
          ]} />
        <input type="search" aria-label="Search the registry" placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>

      <div className="card scr-table">
        {tab === "agents" && agents.length > 0 && (
          <table>
            <thead><tr><th>Agent</th><th>What it does</th><th className="num">{t("agents.toolCount")}</th></tr></thead>
            <tbody>
              {agents.map((a) => (
                <tr key={a.key}><td><b>{a.name}</b> <span className="mono muted">{a.key}</span></td><td>{a.description}</td><td className="num">{a.tools}</td></tr>
              ))}
            </tbody>
          </table>
        )}
        {tab === "tools" && tools.length > 0 && (
          <table>
            <thead><tr><th>Tool</th><th>Risk</th><th>Runs</th></tr></thead>
            <tbody>
              {tools.map((tool) => (
                <tr key={tool.name}>
                  <td className="mono">{tool.name}</td>
                  <td><span className={riskChip(tool.risk)}>{tool.risk}</span></td>
                  <td>{tool.in_process ? "in-process (gated)" : "sandbox container"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {(tab === "chat" || tab === "autonomous") && shown.length > 0 && <div className="caps"><CapabilitiesList tools={shown as ToolCapability[]} /></div>}
        {shown.length === 0 && <p className="none">{reg ? "Nothing matches." : err ? "The registry could not be loaded." : "Loading…"}</p>}
      </div>
    </div>
  );
}
