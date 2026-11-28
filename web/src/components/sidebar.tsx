// Sidebar: the glass navigation rail with grouped categories.
// Live is pinned above the groups while a scan runs; the workspace
// switcher (Session 3a) sits under the logo; the live-scan chip and
// attribution footer sit at the bottom.
import { useState } from "react";
import { type Workspace } from "../api";
import { Select } from "./select";

export type ScreenKey =
  | "dashboard" | "scan" | "live" | "workspaces" | "findings" | "target" | "recon" | "brain" | "extracted" | "scraper" | "compare"
  | "repeater" | "export" | "reasoning" | "history" | "modules" | "templates" | "settings" | "landing" | "ai" | "agents" | "hammer";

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
      { key: "recon", label: "Recon", icon: "◈" },
      { key: "brain", label: "Brain", icon: "◐" },
      { key: "extracted", label: "Extracted", icon: "⌗" },
      { key: "scraper", label: "Scraper", icon: "⧉" },
      { key: "hammer", label: "Hammer", icon: "⚒" },
    ],
  },
  {
    // v4 H (option A): primary results visible, secondary screens under More ▾
    label: "Results",
    items: [
      { key: "findings", label: "Findings", icon: "⚑" },
      { key: "ai", label: "AI analyst", icon: "✦" },
      { key: "agents", label: "Agents", icon: "🤖" },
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

// secondary results screens (option A): reachable from "More results ▾"
const MORE_RESULTS: NavItem[] = [
  { key: "compare", label: "Compare", icon: "⇄" },
  { key: "repeater", label: "Repeater", icon: "⇥" },
  { key: "export", label: "Export", icon: "⬒" },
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
}) {
  // the Engine group collapses to keep the rail calm (Session 6);
  // remembered across restarts like the active workspace.
  const [engineOpen, setEngineOpen] = useState<boolean>(() => {
    try { return localStorage.getItem("zerqon.engineOpen") !== "0"; } catch { return true; }
  });
  const toggleEngine = () => {
    setEngineOpen((v) => {
      try { localStorage.setItem("zerqon.engineOpen", v ? "0" : "1"); } catch { /* ignore */ }
      return !v;
    });
  };

  return (
    <aside className="sidebar">
      <div className="logo" onClick={() => props.onGo("landing")}>
        <img src="/zerqon-logo.svg" alt="ZERQON" className="logo-img" draggable={false} />
        <div>
          <small>local console · v2.1.0</small>
        </div>
      </div>

      {/* workspace switcher (Session 3a): scans + impact economics are
          per workspace; the manager is the Workspaces screen */}
      {props.workspaces && props.workspaces.length > 0 && props.onWorkspace && (
        <div className="ws-switch" title="workspace - its asset-value context drives impact phrasing in chains and reports">
          <Select
            aria-label="active workspace"
            value={props.activeWorkspace ?? props.workspaces[0]?.id ?? ""}
            onChange={(v) => props.onWorkspace!(v)}
            style={{ width: "100%", minWidth: 0 }}
            options={props.workspaces.map((w) => ({ value: w.id, label: w.name }))}
          />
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
                </div>
              ))}
              {/* v4 H (option A): secondary results screens fold under More ▾ */}
              {g.label === "Results" && (
                <details className="more-nav" open={MORE_RESULTS.some((n) => n.key === props.screen)}>
                  <summary>More results</summary>
                  <div className="nav-items" style={{ paddingLeft: 6 }}>
                    {MORE_RESULTS.map((n) => (
                      <div
                        key={n.key}
                        className={`nav-item ${props.screen === n.key ? "active" : ""}`}
                        onClick={() => props.onGo(n.key)}
                      >
                        <span className="ic">{n.icon}</span>
                        {n.label}
                      </div>
                    ))}
                  </div>
                </details>
              )}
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
          <a href="https://github.com/IloveSinigang666/zerqon" target="_blank" rel="noreferrer">github.com/IloveSinigang666/zerqon</a>
          <span>© 2026 · AGPL-3.0 · 127.0.0.1 only</span>
        </div>
      </div>
    </aside>
  );
}
