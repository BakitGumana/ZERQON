// Sidebar: the glass navigation rail with grouped categories.
// Live is pinned above the groups while a scan runs; the workspace
// switcher (Session 3a) sits under the logo; the live-scan chip and
// attribution footer sit at the bottom.
import { useState } from "react";
import { type Workspace } from "../api";

export type ScreenKey =
  | "dashboard" | "scan" | "live" | "workspaces" | "findings" | "target" | "brain" | "extracted" | "scraper" | "compare"
  | "notebook" | "export" | "reasoning" | "history" | "modules" | "templates" | "settings" | "landing";

type NavItem = { key: ScreenKey; label: string; icon: string };

const GROUPS: Array<{ label: string; items: NavItem[] }> = [
  {
    label: "Overview",
    items: [
      { key: "dashboard", label: "Dashboard", icon: "◱" },
      { key: "scan", label: "Scan", icon: "◎" },
      { key: "workspaces", label: "Workspaces", icon: "▣" },
    ],
  },
  {
    label: "Surface",
    items: [
      { key: "target", label: "Target", icon: "◈" },
      { key: "brain", label: "Brain", icon: "◐" },
      { key: "extracted", label: "Extracted", icon: "⌗" },
      { key: "scraper", label: "Scraper", icon: "⧉" },
    ],
  },
  {
    label: "Results",
    items: [
      { key: "findings", label: "Findings", icon: "⚑" },
      { key: "compare", label: "Compare", icon: "⇄" },
      { key: "notebook", label: "Notebook", icon: "✎" },
      { key: "export", label: "Export", icon: "⬒" },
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
  workspaces?: Workspace[];
  activeWorkspace?: string;
  onWorkspace?: (id: string) => void;
  queueDepth?: number;  // Session 4 queue: badge on Scan
  noteCount?: number;   // workspace notebook: badge on Notebook (Session 6)
}) {
  // the Engine group collapses to keep the rail calm (Session 6);
  // remembered across restarts like the active workspace.
  const [engineOpen, setEngineOpen] = useState<boolean>(() => {
    try { return localStorage.getItem("rmw.engineOpen") !== "0"; } catch { return true; }
  });
  const toggleEngine = () => {
    setEngineOpen((v) => {
      try { localStorage.setItem("rmw.engineOpen", v ? "0" : "1"); } catch { /* ignore */ }
      return !v;
    });
  };

  return (
    <aside className="sidebar">
      <div className="logo" onClick={() => props.onGo("landing")}>
        <span className="dot" />
        <div>
          <b>Roast My Website</b>
          <small>local console · v2.1.0</small>
        </div>
      </div>

      {/* workspace switcher (Session 3a): scans + impact economics are
          per workspace; the manager is the Workspaces screen */}
      {props.workspaces && props.workspaces.length > 0 && props.onWorkspace && (
        <div className="ws-switch" title="workspace — its asset-value context drives impact phrasing in chains and reports">
          <select aria-label="active workspace"
            value={props.activeWorkspace ?? props.workspaces[0]?.id ?? ""}
            onChange={(e) => props.onWorkspace!(e.target.value)}
          >
            {props.workspaces.map((w) => (
              <option key={w.id} value={w.id}>
                {w.name}
              </option>
            ))}
          </select>
        </div>
      )}

      <nav className="side-nav">
        {props.runningId && (
          <div className={`nav-item ${props.screen === "live" ? "active" : ""}`} onClick={() => props.onGo("live")}>
            <span className="ic"><span className="dot-live small" /></span>
            Live
          </div>
        )}
        {GROUPS.map((g) => {
          // Engine (Session 6) is collapsible; the others always render.
          const collapsed = g.label === "Engine" && !engineOpen;
          return (
            <div key={g.label}>
              <div
                className={`side-label ${g.label === "Engine" ? "collapsible" : ""}`}
                onClick={g.label === "Engine" ? toggleEngine : undefined}
                title={g.label === "Engine" ? (engineOpen ? "collapse engine screens" : "expand engine screens") : undefined}
              >
                {g.label}
                {g.label === "Engine" && <span className={`chev ${engineOpen ? "open" : ""}`}>▾</span>}
              </div>
              {!collapsed && g.items.map((n) => (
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
                  {n.key === "scan" && (props.queueDepth ?? 0) > 0 && (
                    <span className="count" title="scans waiting in the queue">{props.queueDepth}</span>
                  )}
                  {n.key === "notebook" && (props.noteCount ?? 0) > 0 && (
                    <span className="count" title="notes in this workspace's notebook">{props.noteCount}</span>
                  )}
                </div>
              ))}
            </div>
          );
        })}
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
