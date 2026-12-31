import { useEffect, useState } from "react";
import { api, type ExtractedEntry, type WorkspaceRecon } from "../api";
import { SidePanel, Tabs } from "../components/frame";
import { Skeleton } from "../components/skeleton";
import { useErrorToast } from "../components/toast";
import { useKept } from "../hooks/useKept";

// Extracted screen: what the engine FOUND lying around, across the whole
// workspace (it survives scan deletion). Secret values arrive masked. No
// scraped personal data is shown here: this is inventory and proof only.
type Row = { kind: string; value: string; where: string; when: string; more: Array<[string, string]> };
type Tab = "loot" | "js" | "eco";

const KINDS: Record<string, [label: string, about: string]> = {
  secret: ["Secret", "A key, token or internal setting in a bundle or reachable file (masked)."],
  "exposed-file": ["Exposed file", "A backup, config file or directory reachable without signing in."],
  sourcemap: ["Source map", "Publishes the original source code."],
  endpoint: ["Endpoint", "A route that exists in code but may never have been crawled."],
  param: ["Parameter", "Read by the page's own code; the crawl never saw it."],
  sink: ["DOM sink", "A place where unsafe input would run (innerHTML, eval…)."],
};
const TAB_KINDS = { loot: ["secret", "exposed-file", "sourcemap"], js: ["endpoint", "param", "sink"] };
const EMPTY: Record<Tab, string> = {
  loot: "No secrets, exposed files or source maps found yet.",
  js: "No endpoints, hidden parameters or DOM sinks found yet.",
  eco: "No third-party scripts or recon entries yet.",
};
const PAGE = 200;

const fromEntry = (e: ExtractedEntry): Row => ({
  kind: KINDS[e.kind]?.[0] ?? e.kind,
  value: e.value,
  where: e.file || e.target.replace(/^https?:\/\//, ""),
  when: e.when ?? "",
  more: [["About", KINDS[e.kind]?.[1] ?? ""], ["Target", e.target], ["File", e.file ?? ""], ["Found", e.when ?? ""], ["Context", e.context ?? ""]],
});

export function ExtractedScreen(props: { workspaceId: string | null; scanId: string | null }) {
  const [tab, setTab] = useKept<Tab>("extracted.tab", "loot");
  const [q, setQ] = useKept("extracted.q", "");
  const [data, setData] = useState<Awaited<ReturnType<typeof api.workspaceExtracted>> | null>(null);
  const [recon, setRecon] = useState<WorkspaceRecon | null>(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState("");
  useErrorToast(err);
  const [attempt, setAttempt] = useState(0);
  const [limit, setLimit] = useState(PAGE);
  const [open, setOpen] = useState<Row | null>(null);

  useEffect(() => {
    setErr(""); setOpen(null); setData(null); setRecon(null);
    if (!props.workspaceId) { setLoading(false); return; }
    setLoading(true);
    let live = true;
    void Promise.allSettled([api.workspaceExtracted(props.workspaceId), api.workspaceRecon(props.workspaceId)]).then(([d, r]) => {
      if (!live) return;
      if (d.status === "fulfilled") setData(d.value);
      if (r.status === "fulfilled") setRecon(r.value);
      const failed = [d, r].find((x) => x.status === "rejected");
      if (failed) setErr(String((failed as PromiseRejectedResult).reason));
      setLoading(false);
    });
    return () => { live = false; };
  }, [props.workspaceId, props.scanId, attempt]);

  const entries = (data?.entries ?? []).filter((e) => !props.scanId || e.scan_id === props.scanId);
  const all: Record<Tab, Row[]> = {
    loot: entries.filter((e) => TAB_KINDS.loot.includes(e.kind)).map(fromEntry),
    js: entries.filter((e) => TAB_KINDS.js.includes(e.kind)).map(fromEntry),
    eco: [
      ...(recon?.ecosystem ?? []).map((g) => ({
        kind: "Third-party host", value: g.host, where: `${g.scripts.length} script${g.scripts.length === 1 ? "" : "s"}`, when: "",
        more: [["Scripts", g.scripts.join("\n")]] as Array<[string, string]>,
      })),
      ...(recon?.recon ?? []).map((r) => ({
        kind: r.asset_type, value: r.value, where: r.source ?? "", when: `seen ${r.seen_count}×`,
        more: [["Source", r.source ?? ""], ["Seen", `${r.seen_count}×`]] as Array<[string, string]>,
      })),
    ],
  };
  const match = (r: Row) => `${r.value} ${r.kind} ${r.where}`.toLowerCase().includes(q.trim().toLowerCase());
  const shown = all[tab].filter(match);

  return (
    <div className="scr">
      <header className="scr-head">
        <h2>Extracted</h2>
        {data && (
          <span className="muted sub">
            {data.workspace.name} · {props.scanId && tab !== "eco" ? "open scan only" : `${data.scans} scan${data.scans === 1 ? "" : "s"}`}
          </span>
        )}
      </header>

      {!props.workspaceId ? (
        <div className="card"><p className="none">No workspace active. Pick one in the sidebar.</p></div>
      ) : (
        <>
          <div className="scr-filter">
            <Tabs
              label="Extracted inventory"
              active={tab}
              onPick={(k) => { setTab(k); setLimit(PAGE); setOpen(null); }}
              tabs={[
                { key: "loot", label: "Secrets & files", count: all.loot.filter(match).length },
                { key: "js", label: "JavaScript", count: all.js.filter(match).length },
                { key: "eco", label: "Third-party & recon", count: all.eco.filter(match).length },
              ]}
            />
            <input type="search" aria-label="Search extracted items" placeholder="Search" value={q} onChange={(e) => { setQ(e.target.value); setLimit(PAGE); }} />
          </div>
          {loading ? <Skeleton lines={5} /> : (
            <div className="card scr-table">
              <table>
                <thead><tr><th>Value</th><th>Kind</th><th>Where</th><th className="opt">When</th></tr></thead>
                <tbody>
                  {shown.slice(0, limit).map((r, i) => (
                    <tr key={i} className={`clickable${open?.value === r.value && open.kind === r.kind && open.where === r.where ? " selected" : ""}`} tabIndex={0}
                      onClick={() => setOpen(r)} onKeyDown={(e) => { if (e.key === "Enter") setOpen(r); }}>
                      <td className="mono wrap-anywhere">{r.value}</td>
                      <td>{r.kind}</td>
                      <td className="muted wrap-anywhere">{r.where}</td>
                      <td className="opt muted date">{r.when}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {shown.length === 0 && (err
                ? <p className="none">Some of this could not be loaded. <button type="button" className="b sm" onClick={() => setAttempt(attempt + 1)}>Try again</button></p>
                : <p className="none">{all[tab].length === 0 ? EMPTY[tab] : "Nothing matches."}</p>)}
              {shown.length > limit && (
                <p className="more"><button type="button" className="b sm" onClick={() => setLimit(limit + PAGE)}>Show {Math.min(PAGE, shown.length - limit)} more</button></p>
              )}
            </div>
          )}
        </>
      )}

      {open && (
        <SidePanel title={open.value} sub={open.kind} onClose={() => setOpen(null)}>
          <dl className="facts">
            {open.more.filter(([, v]) => v).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
          </dl>
        </SidePanel>
      )}
    </div>
  );
}
