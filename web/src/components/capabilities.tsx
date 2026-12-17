import { type ToolCapability } from "../api";

// The AI capabilities panel (operator request): nothing in the console said
// what the AI can actually call. This renders a tool list from the server's
// /capabilities endpoints - which build from the SAME registries the tiers
// run - so the panel can never drift from what the model gets. Risk chips
// carry the governance story: write/destructive tools wait for the
// operator's approval before they run.

function riskChip(risk: string): string {
  if (risk === "destructive") return "chip err";
  if (risk === "write") return "chip warn";
  if (risk === "network") return "chip info";
  return "chip ok";
}

function riskLabel(risk: string): string {
  if (risk === "destructive") return "destructive - asks first";
  if (risk === "write") return "write - asks first";
  if (risk === "network") return "network";
  return "read-only";
}

// risk groups, in display order: the safe tiers first.
const RISK_ORDER = ["read", "network", "write", "destructive"] as const;

export function CapabilitiesList({ tools }: { tools: ToolCapability[] }) {
  if (tools.length === 0) {
    return <p className="muted small">No tools registered.</p>;
  }
  const groups = RISK_ORDER.map((risk) => ({
    risk,
    tools: tools.filter((t) => t.risk === risk),
  })).filter((g) => g.tools.length > 0);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
      {groups.map((g) => (
        <div key={g.risk}>
          <div className="muted small" style={{ marginBottom: 4 }}>
            <span className={riskChip(g.risk)}>{riskLabel(g.risk)}</span>{" "}
            <span>{g.tools.length} tool{g.tools.length === 1 ? "" : "s"}</span>
          </div>
          <table style={{ width: "100%" }}>
            <tbody>
              {g.tools.map((tool) => (
                <tr key={tool.name}>
                  <td className="mono small" style={{ width: "11em", whiteSpace: "nowrap" }}>{tool.name}</td>
                  <td className="small">{tool.summary}</td>
                  <td className="muted small" style={{ whiteSpace: "nowrap" }}>
                    {tool.in_process ? "in-process (gated)" : "sandboxed"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
    </div>
  );
}
