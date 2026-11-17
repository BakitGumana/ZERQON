// Sidebar: the glass navigation rail with grouped categories.
// Live is pinned above the groups while a scan runs; the live-scan chip
// and attribution footer sit at the bottom.
export type ScreenKey =
  | "dashboard" | "scan" | "live" | "findings" | "target" | "intel" | "compare" | "reasoning"
  | "history" | "modules" | "templates" | "settings" | "landing";

type NavItem = { key: ScreenKey; label: string; icon: string };

const GROUPS: Array<{ label: string; items: NavItem[] }> = [
  {
    label: "Overview",
    items: [
      { key: "dashboard", label: "Dashboard", icon: "◱" },
      { key: "scan", label: "Scan", icon: "◎" },
    ],
  },
  {
    label: "Surface",
    items: [
      { key: "target", label: "Target", icon: "◈" },
      { key: "intel", label: "Intel", icon: "⌗" },
    ],
  },
  {
    label: "Results",
    items: [
      { key: "findings", label: "Findings", icon: "⚑" },
      { key: "compare", label: "Compare", icon: "⇄" },
      { key: "history", label: "History", icon: "≡" },
    ],
  },
  {
    label: "Engine",
    items: [
      { key: "reasoning", label: "Reasoning", icon: "⌘" },
      { key: "modules", label: "Modules", icon: "⚙" },
      { key: "templates", label: "Templates", icon: "▤" },
      { key: "settings", label: "Settings", icon: "✳" },
    ],
  },
];

export function Sidebar(props: {
  screen: ScreenKey;
  onGo: (s: ScreenKey) => void;
  runningId: string;
  runningTarget: string;
  findingsCount: number;
  liveRequests?: number;
}) {
  return (
    <aside className="sidebar">
      <div className="logo" onClick={() => props.onGo("landing")}>
        <span className="dot" />
        <div>
          <b>Roast My Website</b>
          <small>local console · v2.0.0</small>
        </div>
      </div>

      <nav className="side-nav">
        {props.runningId && (
          <div className={`nav-item ${props.screen === "live" ? "active" : ""}`} onClick={() => props.onGo("live")}>
            <span className="ic"><span className="dot-live small" /></span>
            Live
          </div>
        )}
        {GROUPS.map((g) => (
          <div key={g.label}>
            <div className="side-label">{g.label}</div>
            {g.items.map((n) => (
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
          </div>
        ))}
      </nav>

      <div className="side-bottom">
        {props.runningId && (
          <div className="live-chip" onClick={() => props.onGo("live")} title={props.runningTarget}>
            <span className="dot-live small" />
            <div className="live-chip-txt">
              <span className="mono small">{props.runningTarget.replace(/^https?:\/\//, "")}</span>
              <span className="mono small muted">{props.liveRequests ?? 0} requests · running</span>
            </div>
          </div>
        )}
        <div className="side-foot">
          <a href="https://github.com/IloveSinigang666/roastmywebsite" target="_blank" rel="noreferrer">github.com/IloveSinigang666/roastmywebsite</a>
          <span>© 2026 · AGPL-3.0 · 127.0.0.1 only</span>
        </div>
      </div>
    </aside>
  );
}
