import { useEffect, useMemo, useState } from "react";
import { useKept } from "../hooks/useKept";
import { api, type Asset } from "../api";
import { Tabs } from "../components/frame";
import { Skeleton } from "../components/skeleton";
import { useErrorToast } from "../components/toast";

// Recon screen: what the recon modules found for one scan - subdomains, stack
// fingerprints, ports, DNS records, historical URLs. The tabs are the asset
// types this scan really has.
const PAGE = 200;

export function ReconScreen(props: { scanId: string | null; target?: string }) {
  const [assets, setAssets] = useState<Asset[] | null>(null);
  const [err, setErr] = useState("");
  useErrorToast(err);
  const [picked, setPicked] = useKept("recon.typeFilter", "");
  const [text, setText] = useKept("recon.text", "");
  const [limit, setLimit] = useState(PAGE);

  useEffect(() => {
    setErr("");
    if (!props.scanId) {
      setAssets([]);
      return;
    }
    setAssets(null);
    let live = true;
    api.listAssets(props.scanId)
      .then((a) => { if (live) setAssets(a); })
      .catch((e) => { if (live) { setAssets([]); setErr(String(e)); } });
    return () => { live = false; };
  }, [props.scanId]);

  const found = useMemo(
    () => (assets ?? []).filter((a) => a.value.toLowerCase().includes(text.trim().toLowerCase())),
    [assets, text],
  );
  // tabs come from every asset, so they stay put while you type a search
  const types = useMemo(() => {
    const total = new Map<string, number>();
    for (const a of assets ?? []) total.set(a.asset_type, (total.get(a.asset_type) ?? 0) + 1);
    return [...total.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([t]) => t);
  }, [assets]);
  // a type kept from another scan may not exist in this one
  const type = types.includes(picked) ? picked : "";
  const shown = type ? found.filter((a) => a.asset_type === type) : found;

  return (
    <div className="scr">
      <header className="scr-head">
        <h2>Recon</h2>
        {props.scanId && props.target && <span className="mono muted sub">{props.target}</span>}
      </header>

      {!props.scanId ? (
        <div className="card"><p className="none">No scan selected. Open one from History to see what it mapped.</p></div>
      ) : assets === null ? <Skeleton lines={5} /> : (
        <>
          <div className="scr-filter">
            <Tabs
              label="Asset type"
              active={type}
              onPick={(k) => { setPicked(k); setLimit(PAGE); }}
              tabs={[
                { key: "", label: "All", count: found.length },
                ...types.map((t) => ({ key: t, label: t, count: found.filter((a) => a.asset_type === t).length })),
              ]}
            />
            <input type="search" aria-label="Search assets" placeholder="Search assets" value={text} onChange={(e) => { setText(e.target.value); setLimit(PAGE); }} />
          </div>
          <div className="card scr-table">
            <table>
              <thead><tr><th>Asset</th><th>Type</th><th>Found by</th></tr></thead>
              <tbody>
                {shown.slice(0, limit).map((a, i) => (
                  <tr key={i}>
                    <td className="mono wrap-anywhere">{a.value}</td>
                    <td>{a.asset_type}</td>
                    <td className="muted">{a.source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {shown.length === 0 && (
              <p className="none">
                {err ? "The assets could not be loaded." : assets.length === 0
                  ? "This scan mapped no assets. Its log says what each source reported." : "No asset matches."}
              </p>
            )}
            {shown.length > limit && (
              <p className="more"><button type="button" className="b sm" onClick={() => setLimit(limit + PAGE)}>Show {Math.min(PAGE, shown.length - limit)} more</button></p>
            )}
          </div>
        </>
      )}
    </div>
  );
}
