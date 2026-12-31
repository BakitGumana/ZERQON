import { useEffect, useRef, useState } from "react";
import { authedURL } from "../api";
import { saveReport } from "./report";
import { showToast } from "./toast";

// ExportDropdown (v4 H): one button replaces the five always-visible export
// links + AI analyst link. Closes on outside click or Escape; every action
// keeps its original handler semantics (downloads hit authedURL, flags fire).
export function ExportDropdown(props: {
  scanID: string;
  findingCount: number;
  onExported: () => void;
  onOpenAnalyst: () => void;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("click", onDoc);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("click", onDoc);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  return (
    <div className={`dropdown${open ? " open" : ""}`} ref={ref}>
      <button
        type="button"
        className="b sm main"
        onClick={() => setOpen((v) => !v)}
        title="export the report or open the AI analyst"
        aria-haspopup="menu"
        aria-expanded={open}
      >
        ⬒ Export
      </button>
      <div className="menu" role="menu">
        <button
          type="button"
          role="menuitem"
          onClick={() => {
            setOpen(false);
            props.onExported();
            window.location.href = authedURL(`/api/scans/${props.scanID}/bounty`);
            showToast("bounty submission export started (impact-first)", "ok");
          }}
        >
          <span>Bounty submission</span>
          <span className="chip ok">impact</span>
        </button>
        <button
          type="button"
          role="menuitem"
          onClick={() => {
            setOpen(false);
            props.onExported();
            window.location.href = authedURL(`/api/scans/${props.scanID}/report?format=md`);
            showToast("report export started", "ok");
          }}
        >
          <span>Markdown report</span>
          <span className="muted small">.md</span>
        </button>
        <button
          type="button"
          role="menuitem"
          onClick={() => {
            setOpen(false);
            props.onExported();
            window.location.href = authedURL(`/api/scans/${props.scanID}/report?format=html`);
            showToast("report export started", "ok");
          }}
        >
          <span>HTML report</span>
          <span className="muted small">.html</span>
        </button>
        <button
          type="button"
          role="menuitem"
          onClick={() => {
            setOpen(false);
            props.onExported();
            showToast("Preparing the PDF…", "ok");
            saveReport(`/api/scans/${props.scanID}/report?format=pdf`).catch((e: Error) => showToast(`PDF was not downloaded: ${e.message}`, "err"));
          }}
        >
          <span>PDF report</span>
          <span className="muted small">.pdf</span>
        </button>
        <button
          type="button"
          role="menuitem"
          onClick={() => {
            setOpen(false);
            props.onExported();
            window.location.href = authedURL(`/api/scans/${props.scanID}/report?format=json`);
            showToast("report export started", "ok");
          }}
        >
          <span>JSON export</span>
          <span className="muted small">.json</span>
        </button>
        <div className="menu-sep" />
        <button
          type="button"
          role="menuitem"
          onClick={() => {
            setOpen(false);
            props.onOpenAnalyst();
          }}
        >
          <span>✦ Open AI analyst</span>
        </button>
        <div className="menu-foot mono small muted">
          {props.findingCount} finding{props.findingCount === 1 ? "" : "s"} in this export
        </div>
      </div>
    </div>
  );
}
