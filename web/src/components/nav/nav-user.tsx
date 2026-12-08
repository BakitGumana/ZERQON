// Operator footer: identity, environment, and a small menu for the actions
// that don't deserve a nav row (settings, shortcuts, collapse, source).

import { useEffect, useRef, useState } from "react";
import { api, type Company } from "../../api";
import { Icon } from "./icons";
import { getTheme, setTheme, type ThemeName } from "../../theme";

const THEME_LABELS: Record<ThemeName, string> = { dark: "Dark", light: "Light", system: "System" };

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
  const [current, setCurrent] = useState<ThemeName>(() => getTheme());
  const [companies, setCompanies] = useState<Company[]>([]);
  const rootRef = useRef<HTMLDivElement>(null);

  // companies load once per menu open (read-only grouping; the switcher
  // gains switching when per-company workspaces land)
  useEffect(() => {
    if (!open) return;
    let alive = true;
    api.companies().then((c) => { if (alive) setCompanies(c); }).catch(() => { /* v2 off */ });
    return () => { alive = false; };
  }, [open]);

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
          <div className="nav-user-sep" />
          <div className="nav-user-section">Account</div>
          {companies.length > 0 && (
            <div className="nav-user-companies">
              {companies.map((c) => (
                <div key={c.id} className="nav-user-company" title="read-only grouping (assets + tasks)">
                  <span className="nav-avatar-dot" aria-hidden="true" />
                  <span>{c.name}</span>
                </div>
              ))}
            </div>
          )}
          <div className="nav-user-sep" />
          <div className="nav-user-section">Theme</div>
          <div className="nav-user-themes" role="group" aria-label="Theme">
            {(["dark", "light", "system"] as ThemeName[]).map((t) => (
              <button
                key={t}
                type="button"
                role="menuitemradio"
                aria-checked={current === t}
                onClick={() => {
                  setTheme(t);
                  setCurrent(t);
                }}
              >
                {THEME_LABELS[t]}
              </button>
            ))}
          </div>
          <div className="nav-user-sep" />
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
