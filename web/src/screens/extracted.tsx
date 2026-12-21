import { useEffect, useState } from "react";
import { api, type ExtractedEntry, type WorkspaceRecon } from "../api";
import { Skeleton } from "../components/skeleton";

// Extracted screen (Session 6): the loot inventory - what the engine
// FOUND lying around, aggregated across the whole workspace (survives
// scan deletion via the persisted target models + recon rows). Three
// sub-tabs:
//   Secrets & files  - secrets baked into bundles/paths, exposed files,
//                      source maps (masked values only, by design)
//   JS intelligence  - endpoints, hidden parameters, DOM sinks
//   Ecosystem & recon- third-party script hosts + persisted recon rows
// Deliberate exclusion: no scraped PII contents - this is inventory
// plus proofs, never harvested user data.
type Tab = "loot" | "js" | "eco";

const TAB_DEFS: Array<[Tab, string, string]> = [
  ["loot", "Secrets & files", "config secrets, exposed files, source maps"],
  ["js", "JS intelligence", "endpoints, hidden parameters, DOM sinks"],
  ["eco", "Ecosystem & recon", "third-party scripts + persisted recon"],
];

const KIND_META: Record<string, { icon: string; blurb: string }> = {
  secret: { icon: "◆", blurb: "keys, tokens and internal config baked into bundles or reachable files (masked)" },
  "exposed-file": { icon: "▤", blurb: "backup/config files and directories reachable without authentication" },
  sourcemap: { icon: "◇", blurb: "source maps publishing the original source code" },
  endpoint: { icon: "→", blurb: "routes that exist in code but may never have been crawled" },
  param: { icon: "⇄", blurb: "parameters read client-side - attack surface the crawl never saw" },
  sink: { icon: "⌁", blurb: "locations where tainted input would execute (innerHTML, eval…)" },
  "third-party": { icon: "◎", blurb: "off-scope scripts the target loads - the supply-chain picture" },
};

export function ExtractedScreen(props: { workspaceId: string | null; scanId: string | null }) {
  const [tab, setTab] = useState<Tab>("loot");
  const [data, setData] = useState<Awaited<ReturnType<typeof api.workspaceExtracted>> | null>(null);
  const [recon, setRecon] = useState<WorkspaceRecon | null>(null);
  const [loading, setLoading] = useState(false);
  const [extractedErr, setExtractedErr] = useState(false);

  useEffect(() => {
    if (!props.workspaceId) {
      setData(null);
      setRecon(null);
      return;
    }
    setLoading(true);
    Promise.all([
      api.workspaceExtracted(props.workspaceId),
      api.workspaceRecon(props.workspaceId).catch(() => null),
    ])
      .then(([d, rc]) => {
        setData(d);
        setRecon(rc);
      })
      .catch(() => { setData(null); setExtractedErr(true); })
      .finally(() => setLoading(false));
  }, [props.workspaceId, props.scanId]);

  const head = <header className="page-head"><div><h2>Extracted</h2></div></header>;

  if (!props.workspaceId) {
    return (
      <>
        {head}
        <div className="panel soon"><p><b>No workspace active.</b></p>
          <p className="muted">Pick a workspace in the sidebar - the extracted inventory aggregates across its scans.</p></div>
      </>
    );
  }

  if (extractedErr && !data) {
    return (
      <>
        {head}
        <div className="panel err mono small">
          couldn't load extracted inventory -
          <button className="btn-curl" style={{ padding: "2px 8px", fontSize: 11 }} onClick={() => { window.location.reload(); }}>retry</button>
        </div>
      </>
    );
  }

  const entries: ExtractedEntry[] = data?.entries ?? [];
  // "this scan only" filter when a scan is open
  const filtered = props.scanId ? entries.filter((e) => e.scan_id === props.scanId) : entries;
  const groups: Array<{ kind: string; items: ExtractedEntry[] }> = [];
  const kinds = tab === "loot" ? ["secret", "exposed-file", "sourcemap"] : tab === "js" ? ["endpoint", "param", "sink"] : ["third-party"];
  for (const k of kinds) {
    const items = filtered.filter((e) => e.kind === k);
    if (items.length) groups.push({ kind: k, items });
  }
  const total = filtered.length;

  return (
    <>
      <header className="page-head">
        <div>
          <h2>Extracted</h2>
          <p className="muted small">
            the loot inventory for workspace <span className="mono">{data?.workspace.name ?? props.workspaceId}</span>
            {" · "}{data?.scans ?? 0} scan{data?.scans === 1 ? "" : "s"} aggregated · {props.scanId ? "filtered to the open scan" : "entire workspace"}
          </p>
        </div>
      </header>
      <div className="tabs" role="tablist" aria-label="Extracted inventory" style={{ marginBottom: 16 }}>
        {TAB_DEFS.map(([k, label, hint]) => (
          <button
            key={k}
            type="button"
            role="tab"
            aria-selected={tab === k}
            className={`tab ${tab === k ? "active" : ""}`}
            onClick={() => setTab(k)}
            title={hint}
          >
            {label}
          </button>
        ))}
      </div>

      {loading && <Skeleton lines={5} />}

      {!loading && tab === "eco" && (
        <>
          <p className="msec">Third-party script hosts · {(recon?.ecosystem ?? []).length}</p>
          {(recon?.ecosystem ?? []).length === 0 ? (
            <p className="muted small">no off-scope scripts observed in any scan of this workspace.</p>
          ) : (
            <div className="panel" style={{ marginBottom: 12 }}>
              {(recon?.ecosystem ?? []).map((g) => (
                <div key={g.host} className="intel-row">
                  <div className="intel-main">
                    <span className="chip info">🌐</span>
                    <span className="mono">{g.host}</span>
                    <span className="muted small">{g.scripts.length} script{g.scripts.length === 1 ? "" : "s"}</span>
                  </div>
                  <div className="mono small muted" style={{ marginTop: 3 }}>{g.scripts.slice(0, 3).join(" · ")}{g.scripts.length > 3 ? " · …" : ""}</div>
                </div>
              ))}
            </div>
          )}
          <p className="msec">Persisted recon · {(recon?.recon ?? []).length}</p>
          {(recon?.recon ?? []).length === 0 ? (
            <p className="muted small">no recon entries persisted for this workspace yet.</p>
          ) : (
            <div className="panel" style={{ marginBottom: 12 }}>
              {(recon?.recon ?? []).slice(0, 50).map((r, i) => (
                <div key={i} className="intel-row">
                  <div className="intel-main">
                    <span className="chip">{r.asset_type}</span>
                    <span className="mono intel-value" style={{ wordBreak: "break-all" }}>{r.value}</span>
                  </div>
                  <div className="mono small muted" style={{ marginTop: 3 }}>{r.source ?? ""}{r.source ? " · " : ""}seen {r.seen_count}×</div>
                </div>
              ))}
              {(recon?.recon ?? []).length > 50 && <p className="muted small" style={{ padding: "6px 12px" }}>…and {(recon?.recon ?? []).length - 50} more</p>}
            </div>
          )}
        </>
      )}

      {!loading && tab !== "eco" && total === 0 && (
        <div className="panel soon"><p><b>Nothing extracted {props.scanId ? "in this scan" : "in this workspace"} yet.</b></p>
          <p className="muted">
            {tab === "loot"
              ? "Secrets, exposed files and source maps appear here when the secrets/exposed-files/JS-analysis modules find them."
              : "Endpoints, hidden parameters and DOM sinks appear here as the JS analysis module reads the target's bundles."}
          </p></div>
      )}

      {!loading && tab !== "eco" && groups.map((g) => {
        const meta = KIND_META[g.kind] ?? { icon: "◆", blurb: "" };
        return (
          <div key={g.kind}>
            <p className="msec">{meta.icon} {g.kind} · {g.items.length} <span className="muted">- {meta.blurb}</span></p>
            <div className="panel" style={{ marginBottom: 12 }}>
              {g.items.map((e, i) => (
                <div key={i} className="intel-row">
                  <div className="intel-main">
                    <span className="mono intel-value" style={{ wordBreak: "break-all" }}>{e.value}</span>
                    {e.context && <div className="mono small muted" style={{ marginTop: 2, whiteSpace: "pre-wrap" }}>{e.context.slice(0, 200)}</div>}
                  </div>
                  <div className="mono small muted" style={{ marginTop: 3 }}>
                    {e.file && <>from <b>{e.file}</b> · </>}
                    {e.when} · {e.target.replace(/^https?:\/\//, "")}
                  </div>
                </div>
              ))}
            </div>
          </div>
        );
      })}
    </>
  );
}
