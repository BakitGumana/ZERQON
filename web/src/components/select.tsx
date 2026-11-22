// AnimatedSelect — a drop-in replacement for native <select> with an
// animated open/close panel, keyboard navigation and click-outside close.
// Native <select> popups can't be animated; this one can.
import { useEffect, useRef, useState } from "react";

export type SelectOption = { value: string; label: string };

export function Select(props: {
  value: string;
  onChange: (v: string) => void;
  options: SelectOption[];
  placeholder?: string;
  style?: React.CSSProperties;
  className?: string;
  disabled?: boolean;
  id?: string;
}) {
  const { value, onChange, options, placeholder = "— select —", style, className, disabled, id } = props;
  const [open, setOpen] = useState(false);
  const [highlight, setHighlight] = useState(0);
  const rootRef = useRef<HTMLDivElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);

  const selected = options.find((o) => o.value === value);
  const label = selected ? selected.label : placeholder;

  // close on outside click
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  // sync highlight with selected on open
  useEffect(() => {
    if (open) {
      const i = Math.max(0, options.findIndex((o) => o.value === value));
      setHighlight(i);
    }
  }, [open, value, options]);

  const onTriggerKey = (e: React.KeyboardEvent) => {
    if (disabled) return;
    if (e.key === "Enter" || e.key === " " || e.key === "ArrowDown") {
      e.preventDefault();
      setOpen(true);
    }
  };

  const onPanelKey = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setHighlight((h) => Math.min(options.length - 1, h + 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setHighlight((h) => Math.max(0, h - 1));
    } else if (e.key === "Enter") {
      e.preventDefault();
      if (options[highlight]) {
        onChange(options[highlight].value);
        setOpen(false);
      }
    } else if (e.key === "Escape") {
      e.preventDefault();
      setOpen(false);
    }
  };

  return (
    <div ref={rootRef} className={`select ${className ?? ""} ${open ? "open" : ""} ${disabled ? "disabled" : ""}`} style={style} id={id}>
      <button
        type="button"
        className="select-trigger"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => !disabled && setOpen((v) => !v)}
        onKeyDown={onTriggerKey}
      >
        <span className="select-label">{label}</span>
        <span className="select-caret" aria-hidden>▾</span>
      </button>
      <div
        ref={panelRef}
        className="select-panel"
        role="listbox"
        tabIndex={-1}
        onKeyDown={onPanelKey}
        style={{
          maxHeight: open ? Math.min(280, options.length * 36 + 8) : 0,
          opacity: open ? 1 : 0,
          transform: open ? "translateY(0)" : "translateY(-4px)",
          pointerEvents: open ? "auto" : "none",
        }}
      >
        <div className="select-panel-inner">
          {options.map((o, i) => (
            <div
              key={o.value}
              role="option"
              aria-selected={o.value === value}
              className={`select-option ${o.value === value ? "selected" : ""} ${i === highlight ? "highlight" : ""}`}
              onClick={() => { onChange(o.value); setOpen(false); }}
              onMouseEnter={() => setHighlight(i)}
            >
              {o.value === value && <span className="select-check">✓</span>}
              {o.label}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
