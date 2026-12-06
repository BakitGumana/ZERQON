// Search entry point: a quiet control styled like a field that opens the
// existing command palette. The shortcut hint matches the platform.

import { Icon } from "./icons";

const isMac = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform);

export function SidebarSearch({ compact, onClick }: { compact: boolean; onClick: () => void }) {
  const keys = isMac ? "⌘ K" : "Ctrl K";
  return (
    <button
      type="button"
      className="nav-search"
      onClick={onClick}
      aria-label="Search console"
      title={compact ? `Search (${keys})` : undefined}
    >
      <Icon name="search" />
      <span className="nav-search-label">Search</span>
      <kbd className="nav-kbd">{keys}</kbd>
    </button>
  );
}
