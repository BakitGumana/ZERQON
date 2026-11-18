import { useEffect, useState } from "react";

// Live typing stream (Phase 3B): the landing terminal's typing feel for
// the live event feed — with a catch-up rule, because this feed streams
// REAL events: freshness beats animation.
//
// Contract: the caller renders every line plain EXCEPT the tail, which
// gets <TypeLine live>. When a newer event arrives, the old tail's `live`
// flips false and it snaps to full text; the new tail types from zero.
// `instant` is the burst signal (caller counts arrivals) — during bursts
// even the tail renders instantly so the display never lags the scan.

function reducedMotion(): boolean {
  return window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
}

export function TypeLine(props: { text: string; live: boolean; instant?: boolean }) {
  const animate = props.live && !props.instant && !reducedMotion();
  const [n, setN] = useState(animate ? 0 : props.text.length);

  useEffect(() => {
    if (!props.live || props.instant || reducedMotion()) {
      setN(props.text.length);
      return;
    }
    let i = 0;
    let t = 0;
    let cancelled = false;
    setN(0);
    const step = () => {
      if (cancelled) return;
      i += 1;
      setN(i);
      if (i < props.text.length) t = window.setTimeout(step, 9);
    };
    t = window.setTimeout(step, 9);
    return () => { cancelled = true; window.clearTimeout(t); };
  }, [props.text, props.live, props.instant]);

  const typing = animate && n < props.text.length;
  return (
    <>
      {props.text.slice(0, n)}
      {typing && <span className="tcursor">▍</span>}
    </>
  );
}

// lineClass maps an event to a color class for the message — the same
// visual language as the landing terminal.
export function lineClass(kind: string, message: string): string {
  if (kind === "finding") return "k-finding";
  if (kind === "module_error" || kind === "scan_error") return "k-err";
  if (/suppressed|suppression|filtered|lowered|blocked|skip/i.test(message)) return "k-warn";
  if (kind === "module_start") return "k-start";
  return "";
}
