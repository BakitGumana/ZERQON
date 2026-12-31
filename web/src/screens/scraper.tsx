import { useEffect, useMemo, useRef, useState } from "react";
import { confirmDelete } from "../components/confirm";
import { useKept } from "../hooks/useKept";
import { api, authedURL, type AgentCrawlJob, type AgentCrawlRow, type HarvestReport, type ScrapeAnnotateJob, type ScrapeAnnotation, type ScrapeDigest, type ScrapeItem, type ScrapePageMeta, type ScrapeRow, type ScrapeSearchHit, type ScrapeStatus } from "../api";
import { showToast, useErrorToast } from "../components/toast";

// Scraper screen (docs/scraper-plan.md): standalone read-only website dump.
// Empty state = launch form; running = polled live progress; results =
// page table + drawer, bundles, API walk, probe plan, exports.
// PII rule: full values render here (console-only); every export is
// redacted server-side.

const KIND_CHIP: Record<string, string> = {
  "content": "chip ok",
  "spa-shell": "chip info",
  "login": "chip warn",
  "json": "chip info",
  "waf-empty": "chip high",
  "error": "chip err",
  "asset": "chip",
};

const STATUS_CHIP: Record<string, string> = {
  "finished": "chip ok",
  "running": "chip info",
  "stopped": "chip warn",
  "failed": "chip err",
  "blocked": "chip err",
};

function kindChip(kind: string) {
  return KIND_CHIP[kind] || "chip";
}

function fmtBytes(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

// shortWhy keeps failure reasons readable in the table; the full text is
// one hover away (title) and unchanged in exports.
function shortWhy(s: string) {
  return s.length > 90 ? s.slice(0, 90) + "…" : s;
}

export function ScraperScreen(props: {
  activeWs: string;
  lastTarget: string;
  authCookie: string;
  onSendToRepeater?: (seed: { method: string; url: string; headers: Array<[string, string]>; body?: string; name?: string }) => void;
  onOpenAgents?: () => void;
}) {
  const [target, setTarget] = useKept("scraper.target", props.lastTarget);
  const [maxPages, setMaxPages] = useKept("scraper.maxPages", 50);
  const [rawHTML, setRawHTML] = useKept("scraper.rawHTML", true);
  const [probeAPIs, setProbeAPIs] = useKept("scraper.probeAPIs", true);
  const [probeParams, setProbeParams] = useKept("scraper.probeParams", true);
  const [dumpAPIs, setDumpAPIs] = useKept("scraper.dumpAPIs", true);
  const [dumpCap, setDumpCap] = useKept("scraper.dumpCap", 2000);
  const [harvest, setHarvest] = useKept("scraper.harvest", true);
  const [downloadFiles, setDownloadFiles] = useKept("scraper.downloadFiles", false);
  const [collSelect, setCollSelect] = useKept("scraper.collSelect", "");
  const [collViews, setCollViews] = useKept("scraper.collViews", "");
  const [bearer, setBearer] = useKept("scraper.bearer", ""); // memory-only: never persisted
  const [live, setLive] = useState<ScrapeStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useErrorToast(err);

  const [rows, setRows] = useState<ScrapeRow[]>([]);
  const [scrapeErr, setScrapeErr] = useState(false);
  const [openID, setOpenID] = useState<string>("");
  const [detail, setDetail] = useState<{
    scrape: ScrapeRow;
    pages: ScrapePageMeta[];
    bundles: ScrapeItem[];
    apis: ScrapeItem[];
    configs?: ScrapeItem[];
    exposures?: ScrapeItem[];
    configleaks?: ScrapeItem[];
    dumps?: ScrapeItem[];
  } | null>(null);
  const [harvestRep, setHarvestRep] = useState<HarvestReport | null>(null);
  const [drawer, setDrawer] = useState<{ meta: ScrapePageMeta; page: ScrapeDigest; html: string } | null>(null);
  const pollRef = useRef<number | null>(null);

  const loadList = () => {
    api.listScrapes(props.activeWs).then(setRows).catch(() => { setRows([]); setScrapeErr(true); });
  };

  useEffect(() => { loadList(); }, [props.activeWs]);

  useEffect(() => () => { if (pollRef.current) window.clearInterval(pollRef.current); }, []);

  const startPolling = () => {
    if (pollRef.current) window.clearInterval(pollRef.current);
    pollRef.current = window.setInterval(() => {
      api.scrapeStatus().then((st) => {
        setLive(st);
        if (st.status !== "running") {
          if (pollRef.current) { window.clearInterval(pollRef.current); pollRef.current = null; }
          loadList();
          if (st.status === "finished") showToast("scrape finished");
          if (st.status === "stopped") showToast(`scrape stopped (${st.stop_why || "operator"})`);
          if (st.status === "failed") showToast("scrape failed");
          if (st.status === "blocked") showToast(`scrape blocked: ${st.blocked || st.stop_why || "bot mitigation"}`, "err");
        }
      }).catch(() => {});
    }, 1500);
  };

  const start = async () => {
    if (!target.trim()) return;
    setBusy(true);
    setErr("");
    try {
      // collections: one per non-empty spec - select name + view
      // templates, one per line as `kind=template` with {id}/{label}
      const collections = collSelect.trim() && collViews.trim()
        ? [{
            select: collSelect.trim(),
            views: Object.fromEntries(
              collViews.split("\n")
                .map((l) => l.trim())
                .filter(Boolean)
                .map((l) => {
                  const eq = l.indexOf("=");
                  return eq > 0 ? [l.slice(0, eq).trim(), l.slice(eq + 1).trim()] : ["view", l];
                })
            ),
          }]
        : undefined;
      const st = await api.scrapeStart({
        target: target.trim(),
        workspace_id: props.activeWs,
        max_pages: maxPages,
        raw_html: rawHTML,
        probe_apis: probeAPIs,
        probe_params: probeParams,
        dump_apis: dumpAPIs,
        dump_cap: dumpCap,
        harvest,
        download_files: downloadFiles,
        collections,
        cookie: props.authCookie || "",
        bearer: bearer || "",
      });
      setLive(st);
      startPolling();
    } catch (e) {
      setErr(String((e as Error).message || e));
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    try {
      await api.scrapeStop(live?.scrape_id || "");
      showToast("scrape stop requested");
    } catch (e) {
      showToast(String((e as Error).message || e));
    }
  };

  const openDetail = async (id: string) => {
    setOpenID(id);
    setDrawer(null);
    setHarvestRep(null);
    try {
      const d = await api.getScrape(id);
      setDetail({
        scrape: d.scrape,
        pages: d.pages,
        bundles: d.bundles,
        apis: d.apis,
        configs: d.configs ?? [],
        exposures: d.exposures ?? [],
        configleaks: d.configleaks ?? [],
        dumps: d.dumps ?? [],
      });
      api.scrapeHarvest(id).then(setHarvestRep).catch(() => setHarvestRep(null));
    } catch (e) {
      showToast(String((e as Error).message || e));
    }
  };

  const openDrawer = async (meta: ScrapePageMeta) => {
    try {
      const r = await api.getScrapePage(openID, meta.id);
      setDrawer({ meta, page: r.page, html: r.html });
    } catch (e) {
      showToast(String((e as Error).message || e));
    }
  };

  const remove = async (id: string) => {
    if (!(await confirmDelete("Delete this scrape?", "Its pages, API records and AI labels are deleted too. This cannot be undone."))) return;
    try {
      await api.deleteScrape(id);
      if (openID === id) { setOpenID(""); setDetail(null); }
      loadList();
    } catch (e) {
      showToast(String((e as Error).message || e));
    }
  };

  const running = live?.status === "running";

  return (
    <>
      <header className="page-head">
        <div>
          <h2>Scraper</h2>
          <p className="muted small">
            Standalone website dump - pages, raw HTML, JS bundles, same-host API surface. Read-only
            (GET only): write tests are <b>planned</b> for the Repeater, never fired automatically.
            Full values visible here; exports are redacted.
          </p>
        </div>
      </header>

      {/* launch form */}
      <div className="panel panel-pad">
        <div className="scanbar" style={{ marginBottom: 14, padding: 0 }}>
          <input
            type="text"
            placeholder="https://your-target.example - same-host crawl"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter" && !running) void start(); }}
            disabled={running}
          />
          {running ? (
            <button className="btn-stop" onClick={() => void stop()}>Stop</button>
          ) : (
            <button className="btn-go" disabled={busy || !target.trim()} onClick={() => void start()}>
              {busy ? "Starting…" : "Scrape"}
            </button>
          )}
        </div>
        <div className="form-2" style={{ alignItems: "start" }}>
          <div>
            <div className="form-group-title"><span>Crawl scope</span><span className="rule" /></div>
            <label className="set-card-label">
              <span className="field-head">
                <span>Max pages</span>
                <b className="mono">{maxPages}</b>
              </span>
              <input type="range" min={1} max={500} value={maxPages} disabled={running}
                onChange={(e) => setMaxPages(Number(e.target.value))} />
            </label>
            <div className="toggle-stack">
              <label className="set-toggle">
                <input type="checkbox" checked={rawHTML} disabled={running} onChange={(e) => setRawHTML(e.target.checked)} />
                Store raw HTML (gzip)
              </label>
              <label className="set-toggle">
                <input type="checkbox" checked={probeAPIs} disabled={running} onChange={(e) => setProbeAPIs(e.target.checked)} />
                Probe same-host API paths (GET)
              </label>
              <label className="set-toggle">
                <input type="checkbox" checked={probeParams} disabled={running} onChange={(e) => setProbeParams(e.target.checked)} />
                Parameter probes on readable paths
              </label>
              <label className="set-toggle">
                <input type="checkbox" checked={dumpAPIs} disabled={running} onChange={(e) => setDumpAPIs(e.target.checked)} />
                Dump openly readable collections (count-first, capped)
              </label>
              {dumpAPIs && (
                <label className="set-toggle small muted" style={{ paddingLeft: 24 }}>
                  Row cap per entity:
                  <input
                    type="number"
                    value={dumpCap}
                    min={100}
                    max={20000}
                    step={100}
                    disabled={running}
                    onChange={(e) => setDumpCap(Number(e.target.value) || 2000)}
                    style={{ width: 110, marginLeft: 8 }}
                  />
                </label>
              )}
              <label className="set-toggle">
                <input type="checkbox" checked={harvest} disabled={running} onChange={(e) => setHarvest(e.target.checked)} />
                Harvest data (tables, contacts, files, findings)
              </label>
              <label className="set-toggle">
                <input type="checkbox" checked={downloadFiles} disabled={running} onChange={(e) => setDownloadFiles(e.target.checked)} />
                Download found documents (≤20 MB each, for metadata mining)
              </label>
            </div>
          </div>
          <div>
            <div className="form-group-title"><span>Collection options</span><span className="rule" /></div>
            <label className="set-card-label">
              List select name (optional)
              <input type="text" placeholder="list-id" value={collSelect} disabled={running}
                onChange={(e) => setCollSelect(e.target.value)} />
            </label>
            <label className="set-card-label">
              View templates (one per line, kind=URL with {"{id}"})
              <textarea rows={2} placeholder={"view=page.php?id={id}"} value={collViews} disabled={running}
                className="mono" style={{ fontSize: 12, resize: "vertical" }}
                onChange={(e) => setCollViews(e.target.value)} />
            </label>
            <label className="set-card-label">
              Bearer token (optional, memory-only)
              <input type="password" placeholder="eyJ… for token APIs" value={bearer} disabled={running}
                onChange={(e) => setBearer(e.target.value)} />
            </label>
          </div>
        </div>
        {props.authCookie && (
          <p className="muted small" style={{ margin: "8px 0 0" }}>
            Session cookie from Settings rides along - gated pages and the permission map use it.
          </p>
        )}
        {err && <p className="mono small wrap-anywhere" style={{ color: "var(--crit)", margin: "8px 0 0" }}>{err}</p>}
        {running && (
          <div className="panel" style={{ marginTop: 12, background: "var(--glass-soft)", padding: "12px 14px" }}>
            <p className="mono small" style={{ margin: "0 0 6px" }}>
              <span className="dot-live small" style={{ marginRight: 6 }} />
              stage <b>{live?.stage || "…"}</b> · {live?.pages_done ?? 0}/{maxPages} pages ·{" "}
              {live?.bundles_done ?? 0} bundles · {live?.api_paths_done ?? 0} api paths · {fmtBytes(live?.bytes ?? 0)} ·{" "}
              {Math.round(live?.elapsed_seconds ?? 0)}s
            </p>
            <p className="mono small muted" style={{ margin: 0, overflow: "hidden", textOverflow: "ellipsis" }}>
              {live?.current || "…"}
            </p>
          </div>
        )}
      </div>

      {/* coverage map (v3 C7): per-prefix fetched/known */}
      {live?.coverage && Object.keys(live.coverage).length > 0 && (
        <div className="panel" style={{ padding: "8px 12px", marginBottom: 10 }}>
          <b className="small">Coverage</b>
          <div style={{ display: "flex", gap: 12, flexWrap: "wrap", marginTop: 6 }}>
            {Object.entries(live.coverage).sort((a, b) => a[0].localeCompare(b[0])).map(([prefix, c]) => {
              const filled = Math.min(10, Math.round((c.fetched / Math.max(1, c.known)) * 10));
              return (
                <span key={prefix} className="mono small" title={`fetched ${c.fetched} of ${c.known} known under ${prefix}`}>
                  {prefix} {c.fetched}/{c.known}{" "}
                  <span style={{ letterSpacing: 1 }}>
                    {"█".repeat(filled)}{"░".repeat(10 - filled)}
                  </span>
                </span>
              );
            })}
          </div>
        </div>
      )}

      {/* past runs */}
      <h3 className="sect">Scrape runs</h3>
      <div className="panel">
        {scrapeErr && (
          <p className="muted small" style={{ margin: 0, color: "var(--crit)" }}>
            couldn't load scrape runs -
            <button className="btn-curl" style={{ padding: "2px 8px", fontSize: 11 }} onClick={loadList}>retry</button>
          </p>
        )}
        {rows.length === 0 && !scrapeErr ? (
          <p className="muted small" style={{ margin: 0 }}>No scrapes yet - pick a target above.</p>
        ) : (
          <table>
            <thead>
              <tr><th>Target</th><th>Status</th><th className="num">Pages</th><th className="num">Bundles</th><th className="num">API</th><th className="num">Size</th><th className="num">When</th><th></th></tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id} className="clickable" onClick={() => void openDetail(r.id)}>
                  <td className="mono">{r.target}</td>
                  <td>
                    <span className={STATUS_CHIP[r.status] || "chip"}>{r.status}</span>
                    {r.stop_why && (
                      <span className="muted small wrap-anywhere" style={{ marginLeft: 6 }} title={r.stop_why}>
                        {shortWhy(r.stop_why)}
                      </span>
                    )}
                  </td>
                  <td className="mono num">{r.page_count}</td>
                  <td className="mono num">{r.bundle_count}</td>
                  <td className="mono num">{r.api_count}</td>
                  <td className="mono num">{fmtBytes(r.total_bytes)}</td>
                  <td className="mono muted num">{r.started_at ? new Date(r.started_at).toLocaleString() : "-"}</td>
                  <td>
                    <button className="btn-back small"
                      onClick={(e) => { e.stopPropagation(); void remove(r.id); }}>Delete</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* detail: one scrape */}
      {detail && openID && (
        <ScrapeDetail
          detail={detail}
          openID={openID}
          harvest={harvestRep}
          onClose={() => { setOpenID(""); setDetail(null); }}
          onOpenPage={(m) => void openDrawer(m)}
          onSendToRepeater={props.onSendToRepeater}
          onOpenAgents={props.onOpenAgents}
        />
      )}

      {/* drawer: one page */}
      {drawer && (
        <PageDrawer
          data={drawer}
          onClose={() => setDrawer(null)}
        />
      )}
    </>
  );
}

/* ---------- detail: pages + bundles + API + probe plan ---------- */

function ScrapeDetail(props: {
  detail: {
    scrape: ScrapeRow;
    pages: ScrapePageMeta[];
    bundles: ScrapeItem[];
    apis: ScrapeItem[];
    configs?: ScrapeItem[];
    exposures?: ScrapeItem[];
    configleaks?: ScrapeItem[];
    dumps?: ScrapeItem[];
  };
  openID: string;
  harvest: HarvestReport | null;
  onClose: () => void;
  onOpenPage: (m: ScrapePageMeta) => void;
  onSendToRepeater?: (seed: { method: string; url: string; headers: Array<[string, string]>; body?: string; name?: string }) => void;
  onOpenAgents?: () => void;
}) {
  const { scrape, pages, bundles, apis, configs, exposures, configleaks, dumps } = props.detail;
  const { harvest } = props;
  const [fKind, setFKind] = useState("");
  const [fText, setFText] = useKept(`scraper.${props.openID}.fText`, "");

  // ---- advisory AI annotations (phase 2) ----
  const [anns, setAnns] = useState<Record<string, ScrapeAnnotation>>({});
  const [annJob, setAnnJob] = useState<ScrapeAnnotateJob | null>(null);
  const [annBusy, setAnnBusy] = useState(false);
  const [indexed, setIndexed] = useState(0);
  const [query, setQuery] = useKept(`scraper.${props.openID}.query`, "");
  const [hits, setHits] = useState<ScrapeSearchHit[] | null>(null);
  const [searching, setSearching] = useState(false);

  // crawl agent (phase 6a-2): the AI picks which pages to fetch next
  const [crawlJob, setCrawlJob] = useState<AgentCrawlJob | null>(null);
  const [crawlLog, setCrawlLog] = useState<AgentCrawlRow[]>([]);
  const [crawlSummary, setCrawlSummary] = useState("");
  const [crawlSteps, setCrawlSteps] = useKept("scraper.crawlSteps", 15);
  const [crawlOpen, setCrawlOpen] = useState(false);

  const annKey = (kind: string, ref: string) => `${kind}|${ref}`;
  const annFor = (kind: string, ref: string) => anns[annKey(kind, ref)];

  const loadAnnotations = async () => {
    try {
      const [r, ag] = await Promise.all([
        api.scrapeAnnotations(props.openID),
        api.scrapeAgent(props.openID),
      ]);
      const map: Record<string, ScrapeAnnotation> = {};
      (r.annotations ?? []).forEach((a) => { map[annKey(a.kind, a.ref)] = a; });
      setAnns(map);
      setAnnJob(r.job);
      setIndexed(r.indexed ?? 0);
      setCrawlJob(ag.job);
      setCrawlLog(ag.log ?? []);
      setCrawlSummary(ag.summary ?? "");
    } catch { /* annotations are optional */ }
  };

  useEffect(() => {
    void loadAnnotations();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.openID]);

  // poll while an annotation job is live
  useEffect(() => {
    const active = annJob && (annJob.state === "queued" || annJob.state === "running");
    if (!active) return;
    const timer = window.setInterval(async () => {
      try {
        const r = await api.scrapeAnnotations(props.openID);
        const map: Record<string, ScrapeAnnotation> = {};
        (r.annotations ?? []).forEach((a) => { map[annKey(a.kind, a.ref)] = a; });
        setAnns(map);
        setAnnJob(r.job);
        setIndexed(r.indexed ?? 0);
        if (r.job && r.job.state !== "queued" && r.job.state !== "running") {
          setAnnBusy(false);
          const res = r.job.result;
          if (r.job.state === "cancelled") {
            showToast(`annotation stopped - ${res?.annotated ?? 0} label${(res?.annotated ?? 0) === 1 ? "" : "s"} kept`, "info");
          } else if (r.job.state === "error") {
            showToast(`local AI: ${r.job.error ?? "annotation failed"}`, "err");
          } else if (res) {
            const idx = r.job.index ? `, ${r.job.index.indexed} indexed` : "";
            showToast(`local AI: ${res.annotated} labeled, ${res.failed} failed${idx}`, res.failed > 0 ? "info" : "ok");
          }
        }
      } catch { /* transient: keep polling */ }
    }, 1500);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [annJob, props.openID]);

  const annotate = async (force = false) => {
    setAnnBusy(true);
    try {
      const job = await api.annotateScrape(props.openID, force);
      setAnnJob(job);
    } catch (e) {
      setAnnBusy(false);
      showToast(String(e), "err");
    }
  };

  // ---- crawl agent (phase 6a-2) ----

  const crawlActive = Boolean(crawlJob && (crawlJob.state === "queued" || crawlJob.state === "running"));

  useEffect(() => {
    if (!crawlActive) return;
    const timer = window.setInterval(async () => {
      try {
        const r = await api.scrapeAgent(props.openID);
        setCrawlJob(r.job);
        setCrawlLog(r.log ?? []);
        setCrawlSummary(r.summary ?? "");
        if (r.job && r.job.state !== "queued" && r.job.state !== "running") {
          const res = r.job.result;
          if (r.job.state === "cancelled") {
            showToast(`crawl stopped after ${res?.steps ?? 0} pages - the transcript is kept`, "info");
          } else if (r.job.state === "error") {
            showToast(`crawl agent: ${r.job.error ?? "run failed"}`, "err");
          } else if (res) {
            showToast(`crawl finished: ${res.steps} pages fetched by the agent - the dump now covers them`, "ok");
          }
        }
      } catch { /* transient: keep polling */ }
    }, 1500);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [crawlJob, props.openID]);

  const startCrawl = async () => {
    try {
      const j = await api.startScrapeAgent(props.openID, { max_steps: crawlSteps });
      setCrawlJob(j);
      setCrawlOpen(false);
      showToast("crawl agent started - GET-only, every fetch is logged and the pages join the dump", "ok");
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  const stopCrawl = async () => {
    try {
      await api.stopScrapeAgent(props.openID);
      showToast("stopping the crawl agent - the transcript and fetched pages are kept", "info");
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  const clearCrawl = async () => {
    if (!(await confirmDelete("Clear the crawl transcript?", "The fetched pages stay.", "Clear"))) return;
    try {
      await api.clearScrapeAgent(props.openID);
      setCrawlJob(null);
      setCrawlLog([]);
      setCrawlSummary("");
      showToast("crawl transcript cleared - fetched pages stay in the dump", "ok");
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  const stopAnnotate = async () => {
    try {
      await api.stopScrapeAnnotate(props.openID);
      showToast("stopping - labels made so far are kept", "info");
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  const clearAnnotations = async () => {
    if (!(await confirmDelete("Clear the AI labels?", "The scrape itself stays.", "Clear"))) return;
    try {
      const r = await api.clearScrapeAnnotations(props.openID);
      setAnns({});
      setAnnJob(null);
      setAnnBusy(false);
      setIndexed(0);
      setHits(null);
      showToast(`cleared ${r.deleted} AI label${r.deleted === 1 ? "" : "s"} - the scrape is untouched`, "ok");
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  const runSearch = async () => {
    if (!query.trim()) return;
    setSearching(true);
    try {
      const r = await api.scrapeSearch(props.openID, query.trim(), 12);
      setHits(r.hits ?? []);
    } catch (e) {
      setHits(null);
      showToast(String(e), "err");
    } finally {
      setSearching(false);
    }
  };

  // badge for one object; empty when no annotation exists yet
  const AIBadge = ({ kind, ref }: { kind: string; ref: string }) => {
    const a = annFor(kind, ref);
    if (!a) return <span className="muted small">-</span>;
    const chipCls = a.interest >= 4 ? "chip high" : a.interest >= 3 ? "chip warn" : "chip";
    return (
      <span className={chipCls} style={{ cursor: "help" }} title={`advisory (${a.model}): ${a.summary}`}>
        ✦ {a.label}
      </span>
    );
  };

  const filtered = useMemo(() => {
    const out: Array<{ meta: ScrapePageMeta; d: ScrapeDigest }> = [];
    for (const pm of pages) {
      try {
        const d: ScrapeDigest = JSON.parse(pm.digest);
        if (fKind && d.kind !== fKind) continue;
        if (fText && !(`${d.url} ${d.title ?? ""}`.toLowerCase().includes(fText.toLowerCase()))) continue;
        out.push({ meta: pm, d });
      } catch { /* skip malformed */ }
    }
    return out;
  }, [pages, fKind, fText]);

  const withProbePlan = apis.map((it) => ({ it, ap: safeParse<APIPathItem>(it.data) })).filter((x) => x.ap?.write_probe);

  // a pure SPA serves ONE shell for every URL - the crawl is legitimately
  // short, and the bundle/API sections below are the real surface. Say so,
  // or the dump reads as broken.
  const allShell = pages.length > 0 && pages.every((pm) => pm.kind === "spa-shell");

  return (
    <>
      <div className="sect-bar">
        <h3 className="mono small wrap-anywhere">{scrape.target}</h3>
          <div className="pill-row">
            <button className="btn-primary" disabled={annBusy}
              title="advisory local-AI labels for pages, bundles and API paths (enable under Settings → Local AI)"
              onClick={() => void annotate(false)}>
              {annBusy ? "annotating…" : "✦ Annotate"}
            </button>
            <button className="btn-back" disabled={crawlActive}
              title="the AI picks which same-host pages to fetch next (GET-only, capped, logged)"
              onClick={() => setCrawlOpen((v) => !v)}>🤖 AI crawl</button>
            <button className="btn-back" disabled={annBusy}
              title="delete every AI label + the semantic index - the scrape itself is untouched"
              onClick={() => void clearAnnotations()}>Clear AI</button>
            <a className="btn-curl"
              href={authedURL(`/api/scrapes/${props.openID}/export?format=md`)} download>MD</a>
            <a className="btn-curl"
              href={authedURL(`/api/scrapes/${props.openID}/export?format=json`)} download>JSON</a>
            <a className="btn-curl"
              href={authedURL(`/api/scrapes/${props.openID}/export?format=csv`)} download>CSV</a>
            <a className="btn-curl"
              href={authedURL(`/api/scrapes/${props.openID}/export?format=zip`)} download>ZIP</a>
            <button className="btn-back" onClick={props.onClose}>Close</button>
          </div>
      </div>

      {/* AI annotation status + semantic search */}
      {(annJob || indexed > 0) && (
        <div className="panel panel-pad row1">
          <span className="muted small">
            {annJob && (annJob.state === "queued" || annJob.state === "running") ? (
              <>✦ annotating with <span className="mono">{annJob.model}</span>…</>
            ) : annJob?.state === "cancelled" ? (
              <>✦ annotation stopped - <b>{Object.keys(anns).length}</b> labels kept · <b>{indexed}</b> vectors indexed</>
            ) : (
              <>✦ <b>{Object.keys(anns).length}</b> AI labels · <b>{indexed}</b> vectors indexed{annJob?.state === "error" ? <> · <span style={{ color: "var(--warn, #d29922)" }}>last run had errors</span></> : null}
            </>
          )}
          </span>
          <span className="push-row">
            {annJob && (annJob.state === "queued" || annJob.state === "running") && (
              <button className="btn-back"
                title="cancel the annotation pass - labels made so far are kept"
                onClick={() => void stopAnnotate()}>■ Stop</button>
            )}
            <input type="text" placeholder="search by meaning: auth, keys, dashboards…" value={query}
              className="mono" style={{ maxWidth: 260, padding: "3px 8px", fontSize: 12 }}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && void runSearch()} />
            <button className="btn-curl" disabled={searching || !query.trim()}
              title="semantic search over the indexed pages/bundles/API paths (needs the semantic index enabled)"
              onClick={() => void runSearch()}>{searching ? "…" : "Find"}</button>
          </span>
        </div>
      )}

      {/* crawl agent (phase 6a-2) */}
      {(crawlOpen || crawlJob || crawlLog.length > 0) && (
        <div className="panel panel-pad ai">
          <div className="row1 between">
            <b className="small">🤖 AI crawl agent</b>
            <span className="muted small">
              GET-only · same host · every fetch logged · Stop anytime
              {props.onOpenAgents && (
                <button className="btn-curl small" style={{ marginLeft: 8 }} onClick={props.onOpenAgents}>
                  ◉ Mission Control
                </button>
              )}
            </span>
          </div>

          {crawlActive ? (
            <p className="muted small" style={{ margin: "8px 0" }}>
              ✦ {crawlJob?.state} - the model is picking the next pages…
              <button className="btn-back small" style={{ marginLeft: 8 }} onClick={() => void stopCrawl()}>■ Stop</button>
            </p>
          ) : crawlOpen ? (
            <div style={{ marginTop: 8 }}>
              <div style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 8, flexWrap: "wrap" }}>
                <label className="muted small" htmlFor="crawl-steps">Max pages:</label>
                <input id="crawl-steps" type="number" min={1} max={60} value={crawlSteps}
                  onChange={(e) => setCrawlSteps(Number(e.target.value))}
                  style={{ width: 80 }} />
                <button className="btn-primary" onClick={() => void startCrawl()}>
                  🤖 Start crawl
                </button>
                <button className="btn-back" onClick={() => setCrawlOpen(false)}>Cancel</button>
              </div>
            </div>
          ) : (
            <p className="muted small" style={{ margin: "8px 0 0" }}>
              last run: {crawlJob?.result ? `${crawlJob.result.steps} pages` : "-"}
              {crawlJob?.state === "error" ? ` · failed: ${crawlJob.error}` : crawlJob?.state === "cancelled" ? " · stopped" : ""}
            </p>
          )}

          {crawlSummary && (
            <p className="muted small" style={{ margin: "8px 0 0", padding: "8px 10px", background: "var(--glass-soft)", borderRadius: 6 }}>
              <b>Campaign summary:</b> {crawlSummary}
            </p>
          )}

          {crawlLog.length > 0 && (
            <div style={{ marginTop: 10, maxHeight: 260, overflowY: "auto" }}>
              <table>
                <thead><tr><th>#</th><th>URL</th><th>Status</th><th>Why</th></tr></thead>
                <tbody>
                  {crawlLog.map((r) => (
                    <tr key={r.step}>
                      <td className="mono muted">{r.step}</td>
                      <td className="mono clamp" style={{ maxWidth: 320 }}>{r.url}</td>
                      <td className="mono">{r.error ? <span className="chip err" title={r.error}>refused</span> : <span className={`chip ${r.status >= 200 && r.status < 400 ? "ok" : r.status >= 500 ? "err" : "info"}`}>{r.status || "-"}</span>}</td>
                      <td className="muted small clamp" style={{ maxWidth: 240 }}>{r.why}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <div className="pill-row" style={{ padding: "8px 14px" }}>
                <button className="btn-back small" onClick={() => void clearCrawl()}>Clear transcript</button>
              </div>
            </div>
          )}
        </div>
      )}

      {hits && (
        <div className="panel">
          <div className="panel-head-bar">
            <div className="panel-head">
              <b className="small">Semantic hits ({hits.length})</b>
              <button className="btn-back small" onClick={() => setHits(null)}>close</button>
            </div>
          </div>
          {hits.length === 0 ? (
            <p className="empty-note pane-empty">No matches - index more material or rephrase.</p>
          ) : (
            <table>
              <thead><tr><th className="num">Score</th><th>Kind</th><th>Ref</th><th>AI label</th></tr></thead>
              <tbody>
                {hits.map((h) => (
                  <tr key={`${h.kind}|${h.ref}`}>
                    <td className="mono num">{h.score.toFixed(3)}</td>
                    <td><span className="chip info">{h.kind}</span></td>
                    <td className="mono clamp" style={{ maxWidth: 340 }}>{h.ref}</td>
                    <td><AIBadge kind={h.kind} ref={h.ref} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      <h3 className="sect">Pages ({filtered.length}/{pages.length})</h3>
      {allShell && (
        <div className="panel panel-pad ai">
          <p className="muted small" style={{ margin: 0 }}>
            <b>Single-page app detected.</b> The server returns one HTML shell for every URL and
            renders content client-side - the crawl cannot follow JavaScript routes. The real
            surface for this site is below: the mined bundles and the API walk.
          </p>
        </div>
      )}
      <div className="panel">
        <div className="pill-row" style={{ padding: "12px 14px", borderBottom: "1px solid var(--glass-border)", flexWrap: "wrap", gap: 6 }}>
          {["", "content", "spa-shell", "login", "json", "waf-empty", "error"].map((k) => (
            <span key={k || "all"} className={`pchip ${fKind === k ? "on" : ""}`} onClick={() => setFKind(k)}>
              {k || "all kinds"}
            </span>
          ))}
          <input type="text" placeholder="filter pages…" value={fText} className="mono"
            style={{ marginLeft: "auto", maxWidth: 220, padding: "3px 8px", fontSize: 12 }}
            onChange={(e) => setFText(e.target.value)} />
        </div>
        <div style={{ maxHeight: 320, overflowY: "auto" }}>
          <table>
            <thead>
              <tr><th>URL</th><th>Kind</th><th>Code</th><th>Title</th><th>Text</th><th>Emails</th><th>Forms</th><th title="advisory local-AI label">AI</th></tr>
            </thead>
            <tbody>
              {filtered.map(({ meta, d }) => (
                <tr key={meta.id} className="clickable" onClick={() => props.onOpenPage(meta)}>
                  <td className="mono clamp" style={{ maxWidth: 300 }}>{d.url}</td>
                  <td><span className={kindChip(d.kind)}>{d.kind}</span></td>
                  <td className="mono">{d.code || "-"}</td>
                  <td className="muted clamp" style={{ maxWidth: 200 }}>{d.title || "-"}</td>
                  <td className="mono">{fmtBytes(d.text_length)}</td>
                  <td className="mono">{d.emails?.length ?? 0}</td>
                  <td className="mono">{d.forms?.length ?? 0}</td>
                  <td><AIBadge kind="page" ref={meta.url} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* bundles */}
      {bundles.length > 0 && (
        <>
          <h3 className="sect">JS bundles ({bundles.length})</h3>
          <div className="panel">
          <table>
            <thead><tr><th>URL</th><th>SHA-256</th><th>Map</th><th>Literals</th><th>Secrets</th><th title="advisory local-AI label">AI</th></tr></thead>
            <tbody>
              {bundles.map((it) => {
                const b = safeParse<BundleItem>(it.data);
                if (!b) return null;
                return (
                  <tr key={it.id}>
                    <td className="mono clamp" style={{ maxWidth: 280 }}>{b.url}</td>
                    <td className="mono muted small">{(b.sha256 || "").slice(0, 12)}…</td>
                    <td>{b.sourcemap_found ? <span className="chip high">shipped</span> : <span className="muted small">-</span>}</td>
                    <td className="mono">{b.literals?.length ?? 0}</td>
                    <td>{(b.secrets?.length ?? 0) > 0 ? <span className="chip err">{b.secrets!.length}</span> : <span className="muted small">0</span>}</td>
                    <td><AIBadge kind="bundle" ref={b.url} /></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <BundleEvidence bundles={bundles} />
          </div>
        </>
      )}

      {/* API walk */}
      {apis.length > 0 && (
        <>
          <h3 className="sect">API surface (same-host, GET-only)</h3>
          <div className="panel">
          <table>
            <thead><tr><th>Path</th><th>Verdict</th><th>Anonymous</th><th>Count</th><th>With session</th><th>Params</th><th>Schema</th><th title="advisory local-AI label">AI</th></tr></thead>
            <tbody>
              {apis.map((it) => {
                const ap = safeParse<APIPathItem>(it.data);
                if (!ap) return null;
                return (
                  <tr key={it.id}>
                    <td className="mono clamp" style={{ maxWidth: 300 }}>{ap.path}</td>
                    <td><span className="chip">{ap.verdict || "-"}</span></td>
                    <td><StatusWord word={ap.anon} /></td>
                    <td className="mono small">{ap.count ?? "-"}</td>
                    <td>{ap.authed ? <StatusWord word={ap.authed} /> : <span className="muted small">-</span>}</td>
                    <td className="mono small">{(ap.params_confirmed ?? []).join(", ") || "-"}</td>
                    <td className="mono small muted">{ap.schema?.fields?.map((f) => `${f.name}:${f.type}`).slice(0, 6).join(", ") || "-"}</td>
                    <td><AIBadge kind="apipath" ref={it.url || ap.path} /></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <p className="muted small" style={{ margin: "8px 14px 10px" }}>
            200 [] proves the route exists but row-level security hides rows; the flip 401→200 with
            your session is the permission map.
          </p>
          </div>
        </>
      )}

      {/* reconn A: client config / secrets harvested from pages + bundles */}
      {(configleaks?.length ?? 0) > 0 && (
        <>
          <h3 className="sect">Client config / secrets ({configleaks!.length})</h3>
          <div className="panel">
            <table>
              <thead><tr><th>Kind</th><th>Key</th><th>Value</th><th>Source</th></tr></thead>
              <tbody>
                {configleaks!.map((it) => {
                  const c = safeParse<{ key?: string; value?: string; kind?: string; from?: string; source?: string }>(it.data);
                  if (!c) return null;
                  return (
                    <tr key={it.id}>
                      <td><span className={`chip ${c.kind === "apikey" || c.kind === "jwt" ? "warn" : "info"}`}>{c.kind ?? "config"}</span></td>
                      <td className="mono small">{c.key ?? "-"}</td>
                      <td className="mono small" style={{ maxWidth: 360, overflowWrap: "anywhere" }}>{c.value ?? "-"}</td>
                      <td className="mono small clamp" style={{ maxWidth: 260 }} title={c.source ?? it.url}>{c.source ?? it.url}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            <p className="muted small" style={{ margin: "8px 14px 10px" }}>
              App ids, API keys and client origins mined from the page and its bundles - the platform-agnostic
              first step of the reconn methodology. Full values are console-only; exports redact them.
            </p>
          </div>
        </>
      )}

      {/* reconn: stack config probes */}
      {(configs?.length ?? 0) > 0 && (
        <>
          <h3 className="sect">Stack config probes</h3>
          <div className="panel">
            <table>
              <thead><tr><th>App id</th><th>public_settings</th><th>Verdict</th></tr></thead>
              <tbody>
                {configs!.map((it) => {
                  const c = safeParse<Record<string, unknown>>(it.data);
                  if (!c) return null;
                  return (
                    <tr key={it.id}>
                      <td className="mono small">{String(c.app_id ?? "-")}</td>
                      <td className="mono small">{String(c.public_settings ?? "-")}</td>
                      <td>{c.verdict ? <span className="chip ok">{String(c.verdict)}</span> : <span className="muted small">gated or unknown</span>}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}

      {/* reconn: exposure records */}
      {(exposures?.length ?? 0) > 0 && (
        <>
          <h3 className="sect">Exposure - anonymous reads of real data</h3>
          <div className="panel">
            <table>
              <thead><tr><th>Entity</th><th>Path</th><th>Rows</th><th>PII fields</th></tr></thead>
              <tbody>
                {exposures!.map((it) => {
                  const e = safeParse<Record<string, unknown>>(it.data);
                  if (!e) return null;
                  const fRaw = Array.isArray(e.pii_fields) ? (e.pii_fields as string[]) : [];
                  return (
                    <tr key={it.id}>
                      <td>{String(e.entity ?? "-")}</td>
                      <td className="mono small clamp" style={{ maxWidth: 320 }}>{String(e.path ?? "-")}</td>
                      <td className="mono small">{String(e.rows ?? "0")}</td>
                      <td className="mono small">{fRaw.join(", ") || "-"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            <p className="muted small" style={{ margin: "8px 14px 10px" }}>
              These records were served to an anonymous client (no session). The login wall is cosmetic for these endpoints; full rows live in the JSON export.
            </p>
          </div>
        </>
      )}

      {/* reconn: dump */}
      {(dumps?.length ?? 0) > 0 && (
        <>
          <h3 className="sect">Dumped collections</h3>
          <div className="panel panel-pad row1">
            <span className="small muted">Full-values dataset (the dump is the point - these are not redacted):</span>
            <a className="btn-secondary small" href={authedURL(`/api/scrapes/${scrape.id}/dump?format=csv`)}>Download CSV (zip)</a>
            <a className="btn-secondary small" href={authedURL(`/api/scrapes/${scrape.id}/dump?format=jsonl`)}>Download JSONL</a>
          </div>
          <div className="panel">
            <table>
              <thead><tr><th>Entity</th><th>Page (skip)</th><th>Rows</th></tr></thead>
              <tbody>
                {dumps!.map((it) => {
                  const d = safeParse<Record<string, unknown>>(it.data);
                  if (!d) return null;
                  return (
                    <tr key={it.id}>
                      <td>{String(d.entity ?? it.type.replace("dump:", ""))}</td>
                      <td className="mono small">{it.url}</td>
                      <td className="mono small">{String(d.count ?? "-")}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}

      {/* harvest: the data this site gave up */}
      {harvest && ((harvest.contacts?.length ?? 0) + (harvest.files?.length ?? 0) + (harvest.rows?.length ?? 0) + (harvest.kv?.length ?? 0) > 0) && (
        <>
          <h3 className="sect">Harvest</h3>
          <p className="muted small" style={{ margin: "-6px 0 10px" }}>
            {harvest.contacts?.length ?? 0} contacts · {harvest.files?.length ?? 0} documents ·{" "}
            {harvest.rows?.length ?? 0} table records · {harvest.kv?.length ?? 0} findings
            {(harvest.lists?.length ?? 0) > 0 && <> · {harvest.lists!.length} list items</>}
            {(harvest.views?.length ?? 0) > 0 && <> · {harvest.views!.length} captured views</>}
          </p>
          {(harvest.contacts?.length ?? 0) > 0 && (
            <div className="panel">
              <table>
                <thead><tr><th>Type</th><th>Value</th><th>Context</th><th>Seen on</th></tr></thead>
                <tbody>
                  {(harvest.contacts ?? []).map((c, i) => (
                    <tr key={`c${i}`}>
                      <td><span className="chip info">{c.type}</span></td>
                      <td className="mono" style={{ maxWidth: 280, overflowWrap: "anywhere" }}>{c.value}</td>
                      <td className="muted small wrap-anywhere">{c.context || "-"}</td>
                      <td className="mono">{c.sources?.length ?? 0}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {(harvest.files?.length ?? 0) > 0 && (
            <div className="panel">
              <table>
                <thead><tr><th>Document</th><th>Size</th><th>Last modified</th><th>Metadata</th></tr></thead>
                <tbody>
                  {(harvest.files ?? []).map((f, i) => (
                    <tr key={`f${i}`}>
                      <td className="mono clamp" style={{ maxWidth: 320 }}>{f.url}</td>
                      <td className="mono">{f.size_bytes ? fmtBytes(f.size_bytes) : "-"}</td>
                      <td className="mono muted small">{f.last_modified || "-"}</td>
                      <td className="muted small wrap-anywhere">{f.mined || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {(harvest.kv?.length ?? 0) > 0 && (
            <div className="panel">
              <table>
                <thead><tr><th>Label</th><th>Value</th><th>Source</th></tr></thead>
                <tbody>
                  {(harvest.kv ?? []).map((k, i) => (
                    <tr key={`k${i}`}>
                      <td><span className="chip warn">{k.label}</span></td>
                      <td className="mono wrap-anywhere" style={{ maxWidth: 300 }}>{k.value}</td>
                      <td className="mono muted small clamp" style={{ maxWidth: 240 }}>{k.source}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {(harvest.lists?.length ?? 0) > 0 && (
            <div className="panel">
              <table>
                <thead><tr><th>List</th><th>Item id</th><th>Label</th></tr></thead>
                <tbody>
                  {(harvest.lists ?? []).slice(0, 300).map((l, i) => (
                    <tr key={`l${i}`}>
                      <td><span className="chip info">{l.list}</span></td>
                      <td className="mono">{l.id}</td>
                      <td className="muted small wrap-anywhere" style={{ maxWidth: 420 }}>{l.label || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {(harvest.lists?.length ?? 0) > 300 && (
                <p className="muted small" style={{ margin: "6px 14px 8px" }}>
                  showing 300 of {harvest.lists!.length} items
                </p>
              )}
            </div>
          )}
          {(harvest.views?.length ?? 0) > 0 && (
            <div className="panel">
              <table>
                <thead><tr><th>Item</th><th>Label</th><th>View URL</th><th>Code</th></tr></thead>
                <tbody>
                  {(harvest.views ?? []).slice(0, 300).map((v, i) => (
                    <tr key={`v${i}`}>
                      <td className="mono">{v.list}:{v.id}</td>
                      <td className="muted small wrap-anywhere" style={{ maxWidth: 260 }}>{v.label || "-"}</td>
                      <td className="mono clamp" style={{ maxWidth: 320 }}>{v.url}</td>
                      <td className="mono">{v.code || "err"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {(harvest.views?.length ?? 0) > 300 && (
                <p className="muted small" style={{ margin: "6px 14px 8px" }}>
                  showing 300 of {harvest.views!.length} views
                </p>
              )}
            </div>
          )}
          {(harvest.rows?.length ?? 0) > 0 && (
            <div className="panel">
              <div style={{ maxHeight: 320, overflowY: "auto" }}>
                <table>
                  <thead><tr><th>Record</th><th>Source</th></tr></thead>
                  <tbody>
                    {(harvest.rows ?? []).slice(0, 200).map((r, i) => (
                      <tr key={`r${i}`}>
                        <td className="mono small wrap-anywhere" style={{ maxWidth: 520 }}>
                          {(r.fields ?? []).map((f) => `${f.name}: ${f.value}`).join(" · ")}
                        </td>
                        <td className="mono muted small clamp" style={{ maxWidth: 220 }}>{r.source}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {(harvest.rows?.length ?? 0) > 200 && (
                <p className="muted small" style={{ margin: "6px 14px 8px" }}>
                  showing 200 of {harvest.rows!.length} records - the JSON export carries them all
                </p>
              )}
            </div>
          )}
        </>
      )}

      {/* probe plan: operator-executed only */}
      {withProbePlan.length > 0 && (
        <>
          <h3 className="sect warn">Write-probe plan - operator-executed</h3>
          <div className="panel panel-pad warn">
          <p className="muted small" style={{ margin: "0 0 10px" }}>
            The scraper never sends state-changing requests. Each plan below is the exact empty-POST
            the schema oracle needs: fire it yourself in the Repeater.
          </p>
          {withProbePlan.map(({ it, ap }) => (
            <div key={it.id} className="panel" style={{ padding: "10px 12px", marginBottom: 8, background: "var(--glass-soft)" }}>
              <p className="mono small" style={{ margin: "0 0 4px" }}>
                <b>{ap!.write_probe!.method}</b> {ap!.path} · body <b>{ap!.write_probe!.body}</b>
                <button className="btn-curl small" style={{ marginLeft: 10, padding: "1px 8px", fontSize: 11 }}
                  onClick={() => {
                    void navigator.clipboard.writeText(`${ap!.write_probe!.method} ${ap!.path}\n\n${ap!.write_probe!.body}`);
                    showToast("probe copied");
                  }}>Copy</button>
                {props.onSendToRepeater && (
                  <button className="btn-curl small" style={{ marginLeft: 6, padding: "1px 8px", fontSize: 11 }}
                    onClick={() => props.onSendToRepeater!({
                      method: ap!.write_probe!.method,
                      url: (props.detail.scrape.target || "").replace(/\/+$/, "") + ap!.path,
                      headers: [["Content-Type", "application/json"]],
                      body: ap!.write_probe!.body,
                      name: `write probe ${ap!.path}`,
                    })}>Send to Repeater</button>
                )}
              </p>
              <p className="muted small" style={{ margin: "0 0 2px" }}>expect: {ap!.write_probe!.expect}</p>
              <p className="muted small" style={{ margin: 0, color: "var(--med)" }}>risk: {ap!.write_probe!.risk}</p>
            </div>
          ))}
          </div>
        </>
      )}
    </>
  );
}

function BundleEvidence(props: { bundles: ScrapeItem[] }) {
  const [open, setOpen] = useState<number | "">("");
  const items = props.bundles
    .map((it) => ({ it, b: safeParse<BundleItem>(it.data) }))
    .filter((x) => x.b && ((x.b.secrets?.length ?? 0) > 0 || (x.b.literals?.length ?? 0) > 0));
  if (items.length === 0) return null;
  return (
    <div style={{ marginTop: 10, padding: "0 14px 12px" }}>
      {items.map(({ it, b }) => (
        <div key={it.id} style={{ marginBottom: 6 }}>
          <span className="pchip" onClick={() => setOpen(open === it.id ? "" : it.id)}>
            evidence: {b!.url.split("/").pop()}
          </span>
          {open === it.id && (
            <div className="mono small" style={{ padding: "8px 10px", border: "1px solid var(--border)", borderRadius: 8, marginTop: 6, maxHeight: 260, overflowY: "auto" }}>
              {(b!.secrets ?? []).map((s, i) => (
                <p key={`s${i}`} style={{ margin: "0 0 6px" }}>
                  <span className="chip err">{s.kind}</span> <b>{s.value}</b>
                  <span className="muted"> - …{s.context.slice(0, 120)}</span>
                </p>
              ))}
              {(b!.literals ?? []).map((l, i) => (
                <p key={`l${i}`} style={{ margin: "0 0 6px" }}>
                  <span className="chip info">{l.kind}</span> <b>{l.value}</b>
                  <span className="muted"> - …{l.context.slice(0, 100)}</span>
                </p>
              ))}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

function StatusWord(props: { word: string }) {
  const map: Record<string, string> = {
    "200-data": "chip ok", "200-empty": "chip warn", "401": "chip err", "403": "chip err",
    "404": "chip", "not-json": "chip", "err": "chip err",
  };
  return <span className={map[props.word] || "chip"}>{props.word}</span>;
}

/* ---------- drawer: one page's digest + raw HTML ---------- */

const DRAWER_TABS = ["Overview", "Links", "Forms", "Contacts", "Comments", "Raw HTML"] as const;

function PageDrawer(props: { data: { meta: ScrapePageMeta; page: ScrapeDigest; html: string }; onClose: () => void }) {
  const { page } = props.data;
  const [tab, setTab] = useState<(typeof DRAWER_TABS)[number]>("Overview");

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") props.onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <div className="scrape-drawer-overlay" onClick={(e) => { if (e.target === e.currentTarget) props.onClose(); }}>
      <aside className="drawer">
        <div className="drawer-head">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
            <span className="mono small" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>{page.url}</span>
            <button className="btn-back" style={{ flex: "none", padding: "3px 10px", fontSize: 11 }} onClick={props.onClose}>Esc</button>
          </div>
          <div className="meta">
            <span className={kindChip(page.kind)}>{page.kind}</span>
            <span className="chip">{page.code || "ERR"}</span>
            <span className="muted small">{fmtBytes(page.html_length)} html · {fmtBytes(page.text_length)} text</span>
          </div>
        </div>
        <div className="drawer-body">
          <div className="tabs" role="tablist" aria-label="Page details" style={{ margin: "0 0 12px" }}>
            {DRAWER_TABS.map((t) => (
              <button
                key={t}
                type="button"
                role="tab"
                aria-selected={tab === t}
                className={`tab ${tab === t ? "active" : ""}`}
                onClick={() => setTab(t)}
              >
                {t}
              </button>
            ))}
          </div>
          {tab === "Overview" && (
            <>
              {page.title && <p><b>{page.title}</b></p>}
              {page.meta_description && <p className="muted small">{page.meta_description}</p>}
              {page.og && Object.keys(page.og).length > 0 && (
                <p className="mono small muted">{Object.entries(page.og).map(([k, v]) => `og:${k}=${v}`).join(" · ")}</p>
              )}
              {(page.headings ?? []).map((h, i) => (
                <p key={i} style={{ margin: "2px 0", paddingLeft: (h.level - 1) * 12 }}>
                  <span className="muted small">h{h.level}</span> {h.text}
                </p>
              ))}
              {page.manifest && <p className="mono small">manifest: {page.manifest}</p>}
              {(page.scripts ?? []).length > 0 && (
                <p className="mono small muted">scripts: {page.scripts!.join(", ")}</p>
              )}
            </>
          )}
          {tab === "Links" && (
            <table>
              <thead><tr><th>Kind</th><th>Href</th><th>Text</th></tr></thead>
              <tbody>
                {(page.links ?? []).map((l, i) => (
                  <tr key={i}>
                    <td><span className={`chip ${l.internal ? "ok" : ""}`}>{l.kind}</span></td>
                    <td className="mono clamp" style={{ maxWidth: 320 }}>{l.href}</td>
                    <td className="muted small">{l.text || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {tab === "Forms" && (
            (page.forms ?? []).length === 0 ? <p className="muted small">No forms on this page.</p> :
            (page.forms ?? []).map((f, i) => (
              <div key={i} className="panel" style={{ padding: "8px 12px", marginBottom: 8 }}>
                <p className="mono small" style={{ margin: "0 0 4px" }}><b>{f.method || "GET"}</b> {f.action || "(self)"}</p>
                {(f.fields ?? []).map((fl, j) => (
                  <p key={j} className="mono small" style={{ margin: 0 }}>
                    {fl.name} <span className="muted">{fl.type}</span>{fl.required ? <span className="chip warn">required</span> : null}
                  </p>
                ))}
              </div>
            ))
          )}
          {tab === "Contacts" && (
            <>
              {(page.emails ?? []).map((e, i) => (
                <p key={`e${i}`} className="mono small" style={{ margin: "0 0 6px" }}>
                  <span className="chip info">email</span> <b>{e.value}</b>
                  {e.context && <span className="muted"> - …{e.context.slice(0, 90)}</span>}
                </p>
              ))}
              {(page.phones ?? []).map((p, i) => (
                <p key={`p${i}`} className="mono small" style={{ margin: "0 0 6px" }}>
                  <span className="chip info">phone</span> <b>{p.value}</b>
                  {p.context && <span className="muted"> - …{p.context.slice(0, 90)}</span>}
                </p>
              ))}
              {(page.socials ?? []).map((s, i) => (
                <p key={`s${i}`} className="mono small" style={{ margin: "0 0 6px" }}>
                  <span className="chip">social</span> {s}
                </p>
              ))}
              {(page.emails ?? []).length + (page.phones ?? []).length + (page.socials ?? []).length === 0 &&
                <p className="muted small">No contacts on this page.</p>}
            </>
          )}
          {tab === "Comments" && (
            (page.comments ?? []).length === 0 ? <p className="muted small">No HTML comments.</p> :
            (page.comments ?? []).map((c, i) => (
              <p key={i} className="mono small" style={{ margin: "0 0 6px", padding: "6px 8px", border: "1px solid var(--border)", borderRadius: 6 }}>
                <span className="muted">#{i + 1}</span> {c}
              </p>
            ))
          )}
          {tab === "Raw HTML" && (
            props.data.html ?
              <pre className="mono small" style={{ whiteSpace: "pre-wrap", wordBreak: "break-all", margin: 0 }}>{props.data.html}</pre> :
              <p className="muted small">Raw HTML was not stored for this run (toggle was off).</p>
          )}
        </div>
      </aside>
    </div>
  );
}

/* ---------- shared ---------- */

type BundleItem = {
  url: string; sha256: string; status: number; size: number;
  sourcemap_found: boolean; sourcemap_hint?: string;
  literals?: Array<{ value: string; kind: string; context: string }>;
  secrets?: Array<{ value: string; kind: string; context: string }>;
};

type APIPathItem = {
  path: string; code: number; anon: string; verdict?: string; count?: number; authed?: string;
  schema?: { fields?: Array<{ name: string; type: string; example?: string }>; is_sample?: boolean; sample?: string };
  params_confirmed?: string[]; allow?: string;
  write_probe?: { method: string; body: string; expect: string; risk: string; target_sample?: string };
};

function safeParse<T>(s: string): T | null {
  try { return JSON.parse(s) as T; } catch { return null; }
}
