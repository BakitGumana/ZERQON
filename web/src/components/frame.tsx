import { useEffect, useId, useRef, type ReactNode } from "react";

// The shared console frame: every redesigned screen is built from these parts
// and the .scr styles, so buttons, fields and tabs look and sit the same.

// Pop is a button with a small panel in the browser's top layer: nothing on
// the page moves when it opens, and no neighbour can cover it.
function Pop({ label, ariaLabel, className, panelClass, children }: {
  label: ReactNode; ariaLabel: string; className: string; panelClass: string; children: ReactNode;
}) {
  const id = useId();
  const btn = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const close = () => { if (panel.current?.matches(":popover-open")) panel.current.hidePopover(); };
    window.addEventListener("resize", close);
    document.addEventListener("scroll", close, true);
    return () => {
      window.removeEventListener("resize", close);
      document.removeEventListener("scroll", close, true);
    };
  }, []);
  const place = () => {
    const p = panel.current;
    const b = btn.current?.getBoundingClientRect();
    if (!p || !b) return;
    // hidden until placed, so it never flashes in the wrong spot
    if (!p.matches(":popover-open")) { p.style.visibility = ""; return; }
    const { offsetWidth: w, offsetHeight: h } = p;
    p.style.left = `${Math.max(8, Math.min(b.right - w, window.innerWidth - w - 8))}px`;
    p.style.top = `${b.bottom + 4 + h > window.innerHeight ? Math.max(8, b.top - h - 4) : b.bottom + 4}px`;
    p.style.visibility = "visible";
  };
  return (
    <>
      <button ref={btn} type="button" className={className} aria-label={ariaLabel} title={ariaLabel}
        popoverTarget={id} onClick={(e) => e.stopPropagation()}>{label}</button>
      <div ref={panel} id={id} popover="auto" className={panelClass} onToggle={place} onClick={(e) => e.stopPropagation()}>{children}</div>
    </>
  );
}

export type MenuItem = { label: string; onPick: () => void; danger?: boolean; disabled?: boolean };

// Menu: the "⋯" button for rare and destructive actions.
export function Menu({ about, items }: { about: string; items: MenuItem[] }) {
  return (
    <Pop label="⋯" ariaLabel={`More actions: ${about}`} className="b sm" panelClass="pop menu-pop">
      {items.map((it) => (
        <button key={it.label} type="button" className={it.danger ? "danger-item" : undefined} disabled={it.disabled}
          onClick={(e) => { (e.currentTarget.closest("[popover]") as HTMLElement | null)?.hidePopover(); it.onPick(); }}>
          {it.label}
        </button>
      ))}
    </Pop>
  );
}

export function Tabs<K extends string>({ label, tabs, active, onPick }: {
  label: string; tabs: Array<{ key: K; label: string; count?: number }>; active: K; onPick: (k: K) => void;
}) {
  return (
    <div className="scr-tabs" role="tablist" aria-label={label}>
      {tabs.map((t) => (
        <button key={t.key} type="button" role="tab" aria-selected={t.key === active} onClick={() => onPick(t.key)}>
          {t.label}{t.count !== undefined && <span className="n">{t.count}</span>}
        </button>
      ))}
    </div>
  );
}
