// Operator footer: identity, environment, and a small menu for the actions
// that don't deserve a nav row (settings, shortcuts, collapse, source).

import { useEffect, useRef, useState } from "react";
import { Icon } from "./icons";

export function NavUser({
  compact,
  collapsed,
  onGo,
  onShortcuts,
  onToggleCollapsed,
}: {
  compact: boolean;
  collapsed: boolean;
  onGo: (screen: "settings") => void;
  onShortcuts: () => void;
  onToggleCollapsed: () => void;
}) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const run = (fn: () => void) => {
    setOpen(false);
    fn();
  };

  return (
    <div ref={rootRef} className={`nav-user${compact ? " compact" : ""}`}>
      <button
        type="button"
        className="nav-user-trigger"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label="Operator menu"
        title={compact ? "Operator menu" : undefined}
        onClick={() => setOpen((v) => !v)}
      >
        <span className="nav-avatar" aria-hidden="true">
          Z
          <span className="nav-avatar-dot" />
        </span>
        <span className="nav-user-meta">
          <b>Local operator</b>
          <small>127.0.0.1 · AGPL-3.0</small>
        </span>
        <span className="nav-user-chevron" aria-hidden="true"><Icon name="more" /></span>
      </button>

      {open && (
        <div className="nav-user-menu" role="menu">
          <button type="button" role="menuitem" onClick={() => run(() => onGo("settings"))}>
            <span>Settings</span>
            <kbd>G G</kbd>
          </button>
          <button type="button" role="menuitem" onClick={() => run(onShortcuts)}>
            <span>Keyboard shortcuts</span>
            <kbd>?</kbd>
          </button>
          <button type="button" role="menuitem" onClick={() => run(onToggleCollapsed)}>
            <span>{collapsed ? "Expand sidebar" : "Collapse sidebar"}</span>
            <kbd>[</kbd>
          </button>
          <div className="nav-user-sep" />
          <a role="menuitem" href="https://github.com/IloveSinigang666/zerqon" target="_blank" rel="noreferrer">
            <span>Source on GitHub</span>
            <span className="nav-user-ext" aria-hidden="true"><Icon name="external" size={14} /></span>
          </a>
        </div>
      )}
    </div>
  );
}
