// AnimatedSelect - a drop-in replacement for native <select> with an
// animated open/close panel, keyboard navigation and click-outside close.
// Rendered through a portal so no ancestor overflow ever clips it.
import { createPortal } from "react-dom";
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
  const { value, onChange, options, placeholder = "- select -", style, className, disabled, id } = props;
  const [open, setOpen] = useState(false);
  const [highlight, setHighlight] = useState(0);
  const [pos, setPos] = useState<{ top: number; left: number; width: number } | null>(null);
  const rootRef = useRef<HTMLDivElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);

  const selected = options.find((o) => o.value === value);
  const label = selected ? selected.label : placeholder;

  // measure trigger position for the portal panel
  const measure = () => {
    if (rootRef.current) {
      const r = rootRef.current.getBoundingClientRect();
      setPos({ top: r.bottom + 6, left: r.left, width: r.width });
    }
  };

  // close on outside click / Escape
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node) &&
          panelRef.current && !panelRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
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
      measure();
    }
  }, [open, value, options]);

  // re-measure on scroll/resize while open
  useEffect(() => {
    if (!open) return;
    const onScroll = () => measure();
    window.addEventListener("scroll", onScroll, true);
    window.addEventListener("resize", onScroll);
    return () => {
      window.removeEventListener("scroll", onScroll, true);
      window.removeEventListener("resize", onScroll);
    };
  }, [open]);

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

  const panelMaxH = Math.min(320, options.length * 42 + 12);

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
      {open && pos && createPortal(
        <div
          ref={panelRef}
          className="select-panel"
          role="listbox"
          tabIndex={-1}
          onKeyDown={onPanelKey}
          style={{
            top: pos.top,
            left: pos.left,
            minWidth: pos.width,
            maxHeight: panelMaxH,
            opacity: 1,
            transform: "translateY(0)",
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
                {o.value === value
                  ? <span className="select-check">✓</span>
                  : <span className="select-check" aria-hidden />}
                <span className="select-option-label">{o.label}</span>
              </div>
            ))}
          </div>
        </div>,
        document.body,
      )}
    </div>
  );
}
