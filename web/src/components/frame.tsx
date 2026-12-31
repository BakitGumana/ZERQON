import { useEffect, useId, useRef, type ReactNode } from "react";

// The shared console frame: every redesigned screen is built from these parts
// and the .scr styles, so buttons, fields and tabs look and sit the same.

// Pop is a button with a small panel in the browser's top layer: nothing on
// the page moves when it opens, and no neighbour can cover it.
export function Pop({ label, ariaLabel, className, panelClass, children }: {
  label: ReactNode; ariaLabel: string; className: string; panelClass: string; children: ReactNode;
}) {
  const id = useId();
  const btn = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const close = (e: Event) => {
      // a log scrolling elsewhere, or a long value in the panel's own field, is no reason to close
      if (e.type === "scroll" && !(e.target as Node).contains(btn.current)) return;
      if (panel.current?.matches(":popover-open")) panel.current.hidePopover();
    };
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

// Help: the "?" beside a title, holding what used to be a long intro.
export function Help({ about, children }: { about: string; children: ReactNode }) {
  return <Pop label="?" ariaLabel={`About ${about}`} className="b sm help" panelClass="pop help-pop">{children}</Pop>;
}

export function Tabs<K extends string>({ label, tabs, active, onPick }: {
  label: string; tabs: Array<{ key: K; label: string; count?: number }>; active: K; onPick: (k: K) => void;
}) {
  return (
    <div className="scr-tabs" role="tablist" aria-label={label}>
      {tabs.map((t) => (
        <button key={t.key} type="button" role="tab" aria-selected={t.key === active} onClick={() => onPick(t.key)}>
          <span className="t" data-t={t.label}>{t.label}</span>{t.count !== undefined && <span className="n">{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

// SidePanel: details over the right side of the screen, so the list under it
// never moves. Esc or ✕ closes it and focus returns to the row it came from.
export function SidePanel({ title, sub, onClose, children }: { title: string; sub?: ReactNode; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLElement>(null);
  const close = useRef(onClose);
  useEffect(() => { close.current = onClose; });
  useEffect(() => {
    const from = document.activeElement as HTMLElement | null;
    ref.current?.focus({ preventScroll: true });
    const onKey = (e: KeyboardEvent) => {
      // Esc belongs to an open dialog, menu or text field first
      if (e.key !== "Escape" || document.querySelector("dialog[open], :popover-open")) return;
      if ((e.target as HTMLElement | null)?.matches?.("input, textarea, select")) return;
      close.current();
    };
    window.addEventListener("keydown", onKey);
    return () => { window.removeEventListener("keydown", onKey); from?.focus({ preventScroll: true }); };
  }, []);
  return (
    <aside className="drawer over" ref={ref} tabIndex={-1} role="dialog" aria-label={title}>
      <div className="drawer-head">
        <button type="button" className="btn-icon drawer-close" aria-label="Close" title="Close (Esc)" onClick={onClose}>✕</button>
        <h3 className="wrap-anywhere">{title}</h3>
        {sub && <div className="meta">{sub}</div>}
      </div>
      <div className="drawer-body">{children}</div>
    </aside>
  );
}
