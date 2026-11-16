// TopNav: the fresh console shell — horizontal navigation, live-scan chip,
// and the attribution footer line.
export type ScreenKey =
  | "dashboard" | "scan" | "live" | "findings" | "target" | "reasoning"
  | "history" | "modules" | "templates" | "settings" | "landing";

export function TopNav(props: {
  screen: ScreenKey;
  onGo: (s: ScreenKey) => void;
  runningId: string;
  runningTarget: string;
  findingsCount: number;
}) {
  const items: Array<{ key: ScreenKey; label: string; icon: string }> = [
    { key: "dashboard", label: "Dashboard", icon: "◱" },
    { key: "scan", label: "Scan", icon: "◎" },
    { key: "findings", label: "Findings", icon: "⚑" },
    { key: "target", label: "Target", icon: "◈" },
    { key: "reasoning", label: "Reasoning", icon: "⌘" },
    { key: "history", label: "History", icon: "≡" },
    { key: "modules", label: "Modules", icon: "⚙" },
    { key: "templates", label: "Templates", icon: "▤" },
    { key: "settings", label: "Settings", icon: "✳" },
  ];
  return (
    <nav className="topnav">
      <div className="logo" onClick={() => props.onGo("landing")}>
        <span className="dot" />
        <div>
          <b>Roast My Website</b>
          <small>local console · v2.0.0</small>
        </div>
      </div>
      <div className="nav-tabs">
        {items.map((n) => (
          <div
            key={n.key}
            className={`nav-item ${props.screen === n.key ? "active" : ""}`}
            onClick={() => props.onGo(n.key)}
          >
            <span className="ic">{n.icon}</span>
            {n.label}
            {n.key === "findings" && props.findingsCount > 0 && (
              <span className="count">{props.findingsCount}</span>
            )}
          </div>
        ))}
        {props.runningId && (
          <div className={`nav-item ${props.screen === "live" ? "active" : ""}`} onClick={() => props.onGo("live")}>
            <span className="dot-live small" />
            Live
          </div>
        )}
      </div>
      <div className="nav-right">
        <div className="nav-foot">
          <a href="https://github.com/IloveSinigang666/roastmywebsite" target="_blank" rel="noreferrer">github.com/IloveSinigang666/roastmywebsite</a><br />
          © 2026 · AGPL-3.0
        </div>
        {props.runningId && (
          <div className="run-chip" onClick={() => props.onGo("live")} title={props.runningTarget}>
            <span className="dot-live small" />
            <span className="mono small">running</span>
          </div>
        )}
      </div>
    </nav>
  );
}
