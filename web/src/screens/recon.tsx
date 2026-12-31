import { useEffect, useMemo, useState } from "react";
import { useKept } from "../hooks/useKept";
import { api, type Asset } from "../api";
import { Select } from "../components/select";
import { Skeleton } from "../components/skeleton";

// Recon screen: the attack-surface map the recon modules drew -
// subdomains, stack fingerprints, ports, DNS records, historical URLs.
// This data was always stored per scan, but no screen ever read it back;
// this is the view that finally surfaces it (the same rows the CLI
// summary and the report's attack-surface section show).
const MAX_PER_TYPE = 200;

export function ReconScreen(props: { scanId: string | null; target?: string }) {
  const [assets, setAssets] = useState<Asset[] | null>(null);
  const [typeFilter, setTypeFilter] = useKept("recon.typeFilter", "");
  const [text, setText] = useKept("recon.text", "");
  // collapsible type panels: collapsed by default so a large endpoint
  // list never buries the smaller, higher-signal groups; a 2-value
  // preview shows what is inside without expanding
  const [expanded, setExpanded] = useState<Set<string>>(new Set());

  const toggle = (t: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(t)) next.delete(t);
      else next.add(t);
      return next;
    });
  };

  useEffect(() => {
    if (!props.scanId) {
      setAssets([]);
      return;
    }
    setAssets(null);
    api.listAssets(props.scanId)
      .then(setAssets)
      .catch(() => setAssets([]));
  }, [props.scanId]);

  const types = useMemo(() => {
    const counts = new Map<string, number>();
    for (const a of assets ?? []) counts.set(a.asset_type, (counts.get(a.asset_type) ?? 0) + 1);
    return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }, [assets]);

  const shown = useMemo(
    () => (assets ?? []).filter((a) =>
      (!typeFilter || a.asset_type === typeFilter) &&
      (!text || a.value.toLowerCase().includes(text.toLowerCase()))),
    [assets, typeFilter, text],
  );

  const byType = useMemo(() => {
    const out: Record<string, Asset[]> = {};
    for (const a of shown) (out[a.asset_type] ??= []).push(a);
    return out;
  }, [shown]);

  const head = <header className="page-head"><div><h2>Recon</h2></div></header>;

  if (!props.scanId) {
    return (
      <>
        {head}
        <div className="panel soon"><p><b>No scan selected.</b></p>
          <p className="muted">Pick a scan in History - its recon assets (subdomains, tech, ports, endpoints) are stored per scan.</p></div>
      </>
    );
  }
  if (assets === null) {
    return <>{head}<Skeleton lines={5} /></>;
  }

  return (
    <>
      <header className="page-head">
        <div>
          <h2>Recon</h2>
          <p className="muted small">
            {assets.length} asset{assets.length === 1 ? "" : "s"} mapped{props.target ? <> for <span className="mono">{props.target}</span></> : null} ·
            what the recon modules (dns, subdomains, tech, ports, crawl, js_analysis, wayback, ct) discovered.
            Groups are collapsed - click one to expand. Sources that found nothing now say why in the scan log.
          </p>
        </div>
      </header>

      <div className="panel rfilter">
        <Select value={typeFilter} onChange={setTypeFilter}
          options={[{ value: "", label: "All types" }, ...types.map(([t, n]) => ({ value: t, label: `${t} (${n})` }))]} />
        <input type="text" placeholder="search assets…" value={text} onChange={(e) => setText(e.target.value)} />
      </div>

      {assets.length === 0 ? (
        <div className="panel soon"><p><b>No recon assets recorded for this scan.</b></p>
          <p className="muted">Very short scans or an unreachable target can map nothing. The scan log lines (crt.sh / wayback availability) say what each source reported.</p></div>
      ) : (
        Object.entries(byType).map(([t, vals]) => {
          const isOpen = expanded.has(t);
          return (
            <div className="panel casefile" key={t}>
              <div className="casefile-head" onClick={() => toggle(t)} style={{ cursor: "pointer" }}>
                <span className="chip info cf-mod">{isOpen ? "▾" : "▸"} {t}</span>
                <span className="muted small">{vals.length} value{vals.length === 1 ? "" : "s"}{!isOpen && vals.length > 0 && <> · preview: <span className="mono">{vals[0].value}</span>{vals.length > 1 && <> · <span className="mono">{vals[1].value}</span></>}</>}</span>
              </div>
              {isOpen && (
                <div className="casefile-body">
                  {vals.slice(0, MAX_PER_TYPE).map((a, i) => (
                    <div className="arow" key={i}>
                      <span className="mono">{a.value}</span>
                      <span className="muted small">{a.source}</span>
                    </div>
                  ))}
                  {vals.length > MAX_PER_TYPE && (
                    <p className="muted small">… and {vals.length - MAX_PER_TYPE} more (export the report as JSON for the full list).</p>
                  )}
                </div>
              )}
            </div>
          );
        })
      )}
    </>
  );
}
