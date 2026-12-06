// Sidebar shell: brand, search, workspace switcher, grouped destinations and
// the operator footer. Expanded it is a 248px rail; collapsed it is a 64px
// icon rail. Below 900px it becomes the off-canvas drawer owned by App.

import { useEffect, useState } from "react";
import type { Workspace } from "../../api";
import {
  activeParent,
  NAV_GROUPS,
  type NavBadgeState,
  type ScreenKey,
} from "../../navigation/sidebar";
import { Icon } from "./icons";
import { NavDisclosure, NavLink } from "./nav-item";
import { NavUser } from "./nav-user";
import { SidebarSearch } from "./sidebar-search";
import { useIsMobile } from "./sidebar-provider";
import { WorkspaceSwitcher } from "./workspace-switcher";

const OPEN_KEY = "zerqon.nav.open";

function loadOpen(): string[] {
  try {
    const raw = JSON.parse(localStorage.getItem(OPEN_KEY) || "[]");
    return Array.isArray(raw) ? raw.filter((v): v is string => typeof v === "string") : [];
  } catch {
    return [];
  }
}

export function NavSidebar(props: {
  screen: ScreenKey;
  onGo: (screen: ScreenKey) => void;
  runningId: string;
  runningTarget: string;
  findingsCount: number;
  liveRequests?: number;
  workspaces?: Workspace[];
  activeWorkspace?: string;
  onWorkspace?: (id: string) => void;
  queueDepth?: number;
  collapsed: boolean;
  onToggleCollapsed: () => void;
  onSearch: () => void;
  onShortcuts: () => void;
}) {
  const isMobile = useIsMobile();
  // On mobile the drawer is always full width; the rail preference only
  // applies on desktop.
  const compact = props.collapsed && !isMobile;
  const [openIds, setOpenIds] = useState<string[]>(loadOpen);
  const parent = activeParent(props.screen);

  // The branch that owns the current screen is always shown; the persisted
  // list only remembers the branches the operator opened by hand.
  const isOpen = (id: string) => openIds.includes(id) || parent?.id === id;

  useEffect(() => {
    try { localStorage.setItem(OPEN_KEY, JSON.stringify(openIds)); } catch { /* ignore */ }
  }, [openIds]);

  const toggleParent = (id: string) => {
    if (compact) {
      props.onToggleCollapsed();
      setOpenIds((prev) => (prev.includes(id) ? prev : [...prev, id]));
      return;
    }
    setOpenIds((prev) => (prev.includes(id) ? prev.filter((v) => v !== id) : [...prev, id]));
  };

  const badges: NavBadgeState = {
    findings: props.findingsCount,
    queue: props.queueDepth ?? 0,
    runningId: props.runningId,
  };

  return (
    <aside className="sidebar" aria-label="Console navigation">
      <header className="nav-head">
        <button
          type="button"
          className="nav-brand"
          onClick={() => props.onGo("landing")}
          aria-label="ZERQON home"
          title={compact ? "ZERQON home" : undefined}
        >
          {compact ? (
            <span className="nav-brand-mark" aria-hidden="true">Z</span>
          ) : (
            <>
              <img src="/zerqon-logo.svg" alt="ZERQON" className="nav-brand-img" draggable={false} />
              <small>local console · v2.1.0</small>
            </>
          )}
        </button>
        {!isMobile && (
          <button
            type="button"
            className="nav-collapse"
            onClick={props.onToggleCollapsed}
            aria-label={props.collapsed ? "Expand sidebar" : "Collapse sidebar"}
            aria-expanded={!props.collapsed}
            title={props.collapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            <Icon name="panel" />
          </button>
        )}
      </header>

      <SidebarSearch compact={compact} onClick={props.onSearch} />

      <WorkspaceSwitcher
        workspaces={props.workspaces}
        activeWorkspace={props.activeWorkspace}
        onWorkspace={props.onWorkspace}
        compact={compact}
        onExpand={props.onToggleCollapsed}
      />

      <nav className="side-nav" aria-label="Primary">
        {NAV_GROUPS.map((group) => (
          <div className="nav-group" key={group.label}>
            <div className="nav-group-label">{group.label}</div>
            {group.items.map((item) =>
              item.kind === "leaf" ? (
                <NavLink
                  key={item.screen}
                  item={item}
                  active={props.screen === item.screen}
                  compact={compact}
                  badges={badges}
                  onGo={props.onGo}
                />
              ) : (
                <NavDisclosure
                  key={item.id}
                  item={item}
                  screen={props.screen}
                  active={item.children.some((child) => child.screen === props.screen)}
                  open={isOpen(item.id)}
                  compact={compact}
                  badges={badges}
                  onToggle={() => toggleParent(item.id)}
                  onGo={props.onGo}
                />
              ),
            )}
          </div>
        ))}
      </nav>

      <div className="side-bottom">
        {props.runningId && (
          <button
            type="button"
            className={`nav-live${compact ? " compact" : ""}`}
            onClick={() => props.onGo("live")}
            title={compact ? `Live: ${props.runningTarget}` : undefined}
          >
            <span className="dot-live small" aria-hidden="true" />
            <span className="nav-live-txt">
              <b className="mono">{props.runningTarget.replace(/^https?:\/\//, "")}</b>
              <small>{props.liveRequests ?? 0} requests · running</small>
            </span>
          </button>
        )}
        <NavUser
          compact={compact}
          collapsed={props.collapsed}
          onGo={props.onGo}
          onShortcuts={props.onShortcuts}
          onToggleCollapsed={props.onToggleCollapsed}
        />
      </div>
    </aside>
  );
}
