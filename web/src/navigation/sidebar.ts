// Single source of truth for the console's navigation.
//
// The sidebar, the command palette and the keyboard shortcuts all read from
// this file so a destination is declared once. `ScreenKey` still matches the
// existing screens (App.tsx switches on it); the grouped IA simply regroups
// them. New v2 screens are added here as they land.

export type ScreenKey =
  | "dashboard" | "scan" | "live" | "workspaces" | "findings" | "target" | "recon" | "brain" | "extracted" | "scraper" | "compare"
  | "repeater" | "export" | "reasoning" | "history" | "modules" | "templates" | "settings" | "landing" | "ai" | "agents" | "hammer"
  | "autonomous" | "interceptrules" | "approvals" | "traffic" | "coverage" | "surface" | "llm" | "logs" | "agentregistry" | "chat" | "browser"
  | "lab" | "modeloutput";

export type IconName =
  | "dashboard" | "tasks" | "findings" | "assets" | "workspaces"
  | "brain" | "scraper" | "hammer" | "repeater" | "compare" | "export"
  | "agents" | "modules" | "templates" | "settings" | "shield" | "traffic"
  | "search" | "live" | "chevron" | "panel" | "more" | "menu" | "close" | "external";

// Badges are dynamic; the sidebar resolves each kind against live counts.
export type BadgeKind = "findings" | "queue" | "running";

export type NavBadgeState = {
  findings: number;
  queue: number;
  runningId: string;
};

export type NavLeaf = {
  kind: "leaf";
  screen: ScreenKey;
  label: string;
  icon: IconName;
  badge?: BadgeKind;
};

export type NavParent = {
  kind: "parent";
  id: string;
  label: string;
  icon: IconName;
  badge?: BadgeKind;
  children: NavLeaf[];
};

export type NavEntry = NavLeaf | NavParent;

export type NavGroup = {
  label: string;
  items: NavEntry[];
};

// Functions = what the operator does with a target.
// Investigate = the workbenches.
// System = configuration and automation.
export const NAV_GROUPS: NavGroup[] = [
  {
    label: "Functions",
    items: [
      { kind: "leaf", screen: "chat", label: "Chat", icon: "brain" },
      { kind: "leaf", screen: "dashboard", label: "Dashboard", icon: "dashboard" },
      {
        kind: "parent",
        id: "tasks",
        label: "Tasks",
        icon: "tasks",
        badge: "queue",
        children: [
          { kind: "leaf", screen: "scan", label: "New task", icon: "tasks" },
          { kind: "leaf", screen: "autonomous", label: "Autonomous", icon: "agents" },
          { kind: "leaf", screen: "live", label: "Live", icon: "live", badge: "running" },
          { kind: "leaf", screen: "modeloutput", label: "Model output", icon: "live" },
          { kind: "leaf", screen: "surface", label: "Surface", icon: "assets" },
          { kind: "leaf", screen: "history", label: "History", icon: "tasks" },
          { kind: "leaf", screen: "compare", label: "Compare", icon: "compare" },
        ],
      },
      {
        kind: "parent",
        id: "findings",
        label: "Findings",
        icon: "findings",
        badge: "findings",
        children: [
          { kind: "leaf", screen: "findings", label: "All findings", icon: "findings", badge: "findings" },
          { kind: "leaf", screen: "ai", label: "AI analyst", icon: "brain" },
          { kind: "leaf", screen: "reasoning", label: "Reasoning", icon: "templates" },
          { kind: "leaf", screen: "export", label: "Export", icon: "export" },
        ],
      },
      {
        kind: "parent",
        id: "assets",
        label: "Assets",
        icon: "assets",
        children: [
          { kind: "leaf", screen: "target", label: "Target", icon: "assets" },
          { kind: "leaf", screen: "recon", label: "Recon", icon: "scraper" },
          { kind: "leaf", screen: "extracted", label: "Extracted", icon: "export" },
        ],
      },
      { kind: "leaf", screen: "traffic", label: "Traffic", icon: "traffic" },
      { kind: "leaf", screen: "coverage", label: "Coverage", icon: "assets" },
      { kind: "leaf", screen: "workspaces", label: "Workspaces", icon: "workspaces" },
    ],
  },
  {
    label: "Investigate",
    items: [
      { kind: "leaf", screen: "brain", label: "Brain", icon: "brain" },
      { kind: "leaf", screen: "scraper", label: "Scraper", icon: "scraper" },
      { kind: "leaf", screen: "hammer", label: "Hammer", icon: "hammer" },
      { kind: "leaf", screen: "repeater", label: "Repeater", icon: "repeater" },
      { kind: "leaf", screen: "browser", label: "Browser", icon: "live" },
    ],
  },
  {
    label: "System",
    items: [
      {
        kind: "parent",
        id: "agents",
        label: "Agents",
        icon: "agents",
        children: [
          { kind: "leaf", screen: "agentregistry", label: "Registry", icon: "agents" },
          { kind: "leaf", screen: "agents", label: "AI loop", icon: "brain" },
        ],
      },
      { kind: "leaf", screen: "llm", label: "LLM", icon: "brain" },
      { kind: "leaf", screen: "lab", label: "Lab", icon: "live" },
      { kind: "leaf", screen: "logs", label: "Logs", icon: "live" },
      {
        kind: "parent",
        id: "interception",
        label: "Interception",
        icon: "shield",
        children: [
          { kind: "leaf", screen: "interceptrules", label: "Rules", icon: "shield" },
          { kind: "leaf", screen: "approvals", label: "Approvals", icon: "shield" },
        ],
      },
      {
        kind: "parent",
        id: "modules",
        label: "Engine",
        icon: "modules",
        children: [
          { kind: "leaf", screen: "modules", label: "Modules", icon: "modules" },
          { kind: "leaf", screen: "templates", label: "Templates", icon: "templates" },
        ],
      },
      { kind: "leaf", screen: "settings", label: "Settings", icon: "settings" },
    ],
  },
];

// Flat list of every navigable leaf, in sidebar order. The palette uses it.
export const NAV_LEAVES: NavLeaf[] = NAV_GROUPS.flatMap((g) =>
  g.items.flatMap((item) => (item.kind === "leaf" ? [item] : item.children)),
);

// g-prefix shortcuts kept from the previous sidebar; one letter per screen.
export const GO_SHORTCUTS: Record<string, ScreenKey> = {
  d: "dashboard", s: "scan", w: "workspaces", f: "findings", t: "target",
  b: "brain", e: "extracted", n: "repeater", x: "export",
  r: "reasoning", h: "history", m: "modules", g: "settings", a: "ai",
};

// activeParent returns the parent entry that owns a screen, if any.
export function activeParent(screen: ScreenKey): NavParent | undefined {
  for (const group of NAV_GROUPS) {
    for (const item of group.items) {
      if (item.kind === "parent" && item.children.some((c) => c.screen === screen)) {
        return item;
      }
    }
  }
  return undefined;
}
