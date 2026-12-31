import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { confirmDelete } from "../components/confirm";
import { useKept } from "../hooks/useKept";
import { api, authedURL, type HammerJob, type HammerResultRow, type HammerWordlistFile, type Scan } from "../api";
import { showToast, useErrorToast } from "../components/toast";
import { Select } from "../components/select";

// HAMMER (v4.5): the ffuf-style content-discovery workbench. The operator
// owns the throttle (threads default 40, rate 0 = unlimited); results are
// RECORDS - promotion to a finding is an explicit per-result action, the
// engine never reports on its own.
//
// Layout: launch form + live terminal side by side (ffuf's streaming view),
// results table full width below for promotion/export. "All lists" merges
// the drop folder into one deduped FUZZ wordlist - one job, one throttle.

const MODES = [
  { value: "clusterbomb", label: "Clusterbomb - every combination" },
  { value: "pitchfork", label: "Pitchfork - lists paired by index" },
  { value: "sniper", label: "Sniper - one word, every position" },
];

// the shipped extension preset (also on disk as extensions-common.txt):
// web/script/archive/config extensions worth fuzzing beyond the original word
const COMMON_EXTENSIONS = ".php,.php3,.php4,.php5,.php7,.phtml,.phps,.inc,.bak,.old,.orig,.save,.swp,.txt,.md,.json,.xml,.yml,.yaml,.ini,.conf,.config,.env,.sql,.db,.sqlite,.zip,.tar,.tar.gz,.tgz,.rar,.7z,.gz,.bz2,.js,.jsx,.ts,.map,.css,.html,.htm,.aspx,.asp,.jsp,.do,.action,.cgi,.pl,.py,.rb,.sh,.log,.csv,.xls,.xlsx,.pdf,.doc,.docx,.rtf";

const STATUS_CHIP: Record<string, string> = {
  "running": "chip info",
  "done": "chip ok",
  "stopped": "chip warn",
  "failed": "chip err",
};

const TERM_FILTERS = ["all", "hits", "errors"] as const;
type TermFilter = (typeof TERM_FILTERS)[number];

const RESULT_BUFFER = 5000; // rows kept in memory (exports cover the rest)
const TERM_WINDOW = 800; // rows rendered in the terminal (matches AgentTerminal)

type FormState = {
  name: string;
  url: string;
  method: string;
  mode: string;
  threads: number;
  rate: number;
  extensions: string;
  matchStatus: string;
  words: string;
  source: "inline" | "file";
  files: string[];
  autocalibrate: boolean;
  recursion: boolean;
  recursionDepth: number;
  recursionStrategy: string;
  followRedirects: boolean;
  insecure: boolean;
  scanID: string;
};

const INITIAL: FormState = {
  name: "",
  url: "",
  method: "GET",
  mode: "clusterbomb",
  threads: 40,
  rate: 0,
  extensions: "",
  matchStatus: "",
  words: "",
  source: "inline",
  files: [],
  autocalibrate: true,
  recursion: false,
  recursionDepth: 2,
  recursionStrategy: "default",
  followRedirects: false,
  insecure: false,
  scanID: "",
};

function parseWords(text: string): string[] {
  return text.split("\n").map((l) => l.trim()).filter((l) => l.length > 0 && !l.startsWith("#"));
}

function parseExtensions(text: string): string[] {
  return text.split(",").map((e) => e.trim()).filter(Boolean).map((e) => (e.startsWith(".") ? e : "." + e));
}

function rulesOf(matchStatus: string) {
  const rules = [];
  if (matchStatus.trim()) {
    rules.push({ scope: "status", value: matchStatus.trim(), action: "match" });
  }
  return rules;
}

function fmtBytes(n: number): string {
  if (n < 1024) return `${n}B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)}K`;
  return `${(n / 1024 / 1024).toFixed(1)}M`;
}

function fmtElapsed(start?: string | null, end?: string | null, now?: number): string {
  if (!start) return "-";
  const a = new Date(start).getTime();
  const b = end ? new Date(end).getTime() : (now ?? Date.now());
  if (isNaN(a) || isNaN(b) || b < a) return "-";
  const s = Math.round((b - a) / 1000);
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
}

// The live feed is narrow: show the path (the part that changes) and keep
// the full URL in the title. ffuf prints the whole URL, but it has the width.
function displayURL(url: string, origin: string): string {
  if (origin && url.startsWith(origin)) {
    const rest = url.slice(origin.length);
    return rest || "/";
  }
  return url;
}

function statusClass(r: HammerResultRow): string {
  if (r.status === 0) return "ln-err";
  if (r.status >= 500) return "ln-5xx";
  if (r.status >= 400) return "ln-4xx";
  if (r.status >= 300) return "ln-3xx";
  return "ln-2xx";
}

function lineText(r: HammerResultRow): string {
  const code = r.status === 0 ? "ERR" : String(r.status);
  const meta = r.status === 0 ? "transport" : `${fmtBytes(r.size)} ${r.words}w ${r.lines}l ${r.time_ms}ms`;
  return `${String(r.position).padStart(5, "0")}  ${code.padStart(3)}  ${meta}  ${r.url}`;
}

export function HammerScreen(props: { scans: Scan[] }) {
  const [form, setForm] = useKept<FormState>("hammer.form", INITIAL);
  const [jobs, setJobs] = useState<HammerJob[]>([]);
  const [selected, setSelected] = useKept<string>("hammer.selected", "");
  const [liveJob, setLiveJob] = useState<HammerJob | null>(null);
  const [results, setResults] = useState<HammerResultRow[]>([]);
  const [matchedOnly, setMatchedOnly] = useKept("hammer.matchedOnly", false);
  const [counts, setCounts] = useState<{ matched: number; total: number }>({ matched: 0, total: 0 });
  const [wordlists, setWordlists] = useState<HammerWordlistFile[]>([]);
  const [wordlistDir, setWordlistDir] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useErrorToast(err);
  const [termFilter, setTermFilter] = useKept<TermFilter>("hammer.termFilter", "all");
  const [autoScroll, setAutoScroll] = useState(true);
  const [loadingAll, setLoadingAll] = useState(false);
  const [clock, setClock] = useState(() => Date.now());
  const sinceRef = useRef(0);
  const termRef = useRef<HTMLDivElement>(null);

  const set = <K extends keyof FormState>(k: K, v: FormState[K]) => setForm((f) => ({ ...f, [k]: v }));
  const selectedJob = jobs.find((j) => j.id === selected) ?? null;
  const jobView = liveJob?.id === selected ? liveJob : selectedJob;
  const origin = useMemo(() => {
    const raw = jobView?.target ?? "";
    try { return raw ? new URL(raw).origin : ""; } catch { return ""; }
  }, [jobView?.target]);

  const refreshJobs = useCallback(async () => {
    const out = await api.hammerJobs().catch(() => null);
    if (out?.jobs) {
      setJobs(out.jobs);
      // land on the newest job so the live terminal is never a dead panel
      setSelected((cur) => cur || out.jobs![0]?.id || "");
    }
  }, []);

  const refreshWordlists = useCallback(async () => {
    const out = await api.hammerWordlists().catch(() => null);
    if (out?.wordlists) {
      setWordlists(out.wordlists);
      setWordlistDir(out.dir);
    }
  }, []);

  useEffect(() => { void refreshJobs(); void refreshWordlists(); }, [refreshJobs, refreshWordlists]);

  // live feed: drain the result cursor in pages (limit 1000) so a fast run
  // never skips rows; poll fast while running, stop once the job settles
  useEffect(() => {
    if (!selected) {
      setResults([]);
      setCounts({ matched: 0, total: 0 });
      setLiveJob(null);
      return;
    }
    let alive = true;
    let iv = 0;
    sinceRef.current = 0;
    setResults([]);
    setCounts({ matched: 0, total: 0 });
    setLiveJob(null);

    const tick = async () => {
      let cursor = sinceRef.current;
      let last: Awaited<ReturnType<typeof api.hammerJob>> | null = null;
      for (let page = 0; page < 20; page++) {
        const out = await api.hammerJob(selected, `?since=${cursor}&limit=1000`).catch(() => null);
        if (!alive || !out) return;
        last = out;
        if (out.results?.length) {
          setResults((cur) => {
            const seen = new Set(cur.map((r) => r.id));
            const add = out.results!.filter((r) => !seen.has(r.id));
            if (add.length === 0) return cur;
            const next = cur.concat(add);
            return next.length > RESULT_BUFFER ? next.slice(next.length - RESULT_BUFFER) : next;
          });
          cursor = out.next_since ?? cursor;
        }
        if (!out.more) break;
      }
      if (!last) return;
      sinceRef.current = cursor;
      setCounts({ matched: last.matched_count, total: last.total_count });
      setLiveJob(last.job);
      if (last.job.status !== "running") {
        if (iv) { window.clearInterval(iv); iv = 0; }
        void refreshJobs();
      }
    };

    iv = window.setInterval(() => { void tick(); }, 500);
    void tick();
    return () => { alive = false; if (iv) window.clearInterval(iv); };
  }, [selected, refreshJobs]);

  // elapsed clock while a job runs (the poll updates counters, not time)
  useEffect(() => {
    if (jobView?.status !== "running") return;
    const iv = window.setInterval(() => setClock(Date.now()), 1000);
    return () => window.clearInterval(iv);
  }, [jobView?.status]);

  const termRows = useMemo(() => {
    const rows = results.filter((r) => {
      if (termFilter === "hits") return r.matched;
      if (termFilter === "errors") return r.status === 0;
      return true;
    });
    return rows.slice(-TERM_WINDOW);
  }, [results, termFilter]);

  useEffect(() => {
    if (autoScroll && termRef.current) {
      termRef.current.scrollTop = termRef.current.scrollHeight;
    }
  }, [termRows.length, autoScroll]);

  const onTermScroll = () => {
    const el = termRef.current;
    if (!el) return;
    setAutoScroll(el.scrollHeight - el.scrollTop - el.clientHeight < 40);
  };

  const visible = useMemo(
    () => (matchedOnly ? results.filter((r) => r.matched) : results),
    [results, matchedOnly],
  );

  const selectedWords = useMemo(() => {
    const setNames = new Set(form.files);
    return wordlists.filter((w) => setNames.has(w.name)).reduce((n, w) => n + w.lines, 0);
  }, [wordlists, form.files]);

  const inlineWords = useMemo(() => parseWords(form.words), [form.words]);

  const scanOptions = useMemo(() => [
    { value: "", label: "- none (records only) -" },
    ...props.scans.slice(0, 20).map((s) => ({
      value: s.id,
      label: `${s.target.slice(0, 40)} · ${s.mission || s.mode} · ${s.id.slice(0, 8)}`,
    })),
  ], [props.scans]);

  const jobOptions = useMemo(() => jobs.map((j) => ({
    value: j.id,
    label: `${j.name || j.id.slice(0, 8)} · ${j.status} · ${j.done}/${j.total}`,
  })), [jobs]);

  const launch = async () => {
    setErr("");
    if (!form.url.trim()) { setErr("a URL template is required (FUZZ marks the position)"); return; }
    // inline words come from the textarea; file mode names lists from the
    // drop folder - the server reads them and the engine merges same-keyword
    // lists into one deduped FUZZ wordlist ("all at once")
    const wordlistsBody = form.source === "inline"
      ? [{ keyword: "FUZZ", name: "inline", words: inlineWords }]
      : form.files.map((name) => ({ keyword: "FUZZ", name, path: name, words: [] }));
    if (form.source === "inline" && wordlistsBody[0].words.length === 0) {
      setErr("the wordlist is empty");
      return;
    }
    if (form.source === "file" && form.files.length === 0) {
      setErr("pick at least one list from the drop folder (or upload one)");
      return;
    }
    setBusy(true);
    try {
      const job = await api.launchHammer({
        name: form.name.trim() || "hammer",
        target: form.url.trim(),
        template: { method: form.method, url: form.url.trim() },
        wordlists: wordlistsBody,
        mode: form.mode,
        rules: rulesOf(form.matchStatus),
        extensions: parseExtensions(form.extensions),
        autocalibrate: form.autocalibrate,
        recursion: form.recursion,
        recursion_depth: form.recursion ? form.recursionDepth : 0,
        recursion_strategy: form.recursionStrategy,
        threads: form.threads,
        rate: form.rate,
        follow_redirects: form.followRedirects,
        insecure: form.insecure,
        scan_id: form.scanID || undefined,
      });
      showToast("HAMMER job launched");
      setJobs((cur) => [job, ...cur]);
      setSelected(job.id);
    } catch (e) {
      setErr(String(e instanceof Error ? e.message : e));
    } finally {
      setBusy(false);
    }
  };

  const stop = async (id: string) => {
    try { await api.stopHammer(id); showToast("stopping…"); void refreshJobs(); }
    catch (e) { showToast(String(e instanceof Error ? e.message : e)); }
  };

  const remove = async (id: string) => {
    if (!(await confirmDelete("Delete this job?", "Its results are deleted too. This cannot be undone."))) return;
    try {
      await api.deleteHammer(id);
      if (selected === id) setSelected("");
      void refreshJobs();
      showToast("job deleted");
    } catch (e) { showToast(String(e instanceof Error ? e.message : e)); }
  };

  const promote = async (r: HammerResultRow) => {
    if (!selectedJob?.scan_id) { showToast("relaunch with a linked scan to promote"); return; }
    try {
      await api.promoteHammer(selectedJob.id, r.id);
      showToast("promoted to a suspected finding");
    } catch (e) { showToast(String(e instanceof Error ? e.message : e)); }
  };

  // loadAll fetches the complete result set from the API (bypassing the
  // live terminal's 800-row window) so the "matched only" checkbox works
  // on the full dataset, not just what streamed while you watched.
  const loadAll = async () => {
    if (!selectedJob || loadingAll) return;
    setLoadingAll(true);
    try {
      let cursor = 0;
      const all: HammerResultRow[] = [];
      // Loop until no more pages (API caps at 1000/page; large jobs need many pages)
      for (let page = 0; page < 1000; page++) {
        const out = await api.hammerJob(selectedJob.id, `?since=${cursor}&limit=1000`);
        if (!out?.results?.length) break;
        all.push(...out.results);
        cursor = out.next_since ?? cursor;
        if (!out.more) break;
      }
      if (all.length) {
        // merge with existing, dedupe by id
        const seen = new Set(results.map((r) => r.id));
        const add = all.filter((r) => !seen.has(r.id));
        setResults((cur) => [...cur, ...add]);
        showToast(`loaded ${all.length} total records (${add.length} new)`);
      }
    } catch (e) {
      showToast(String(e instanceof Error ? e.message : e));
    } finally {
      setLoadingAll(false);
    }
  };

  const uploadFile = async (file: globalThis.File) => {
    const text = await file.text();
    const count = text.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#")).length;
    if (count === 0) { showToast("the file has no usable words"); return; }
    try {
      await api.uploadHammerWordlist(file.name, text);
      await refreshWordlists();
      setForm((f) => ({
        ...f,
        source: "file",
        files: f.files.includes(file.name) ? f.files : [...f.files, file.name],
      }));
      showToast(`wordlist ${file.name} stored (${count} words)`);
    } catch (e) { showToast(String(e instanceof Error ? e.message : e)); }
  };

  const toggleFile = (name: string) => {
    setForm((f) => ({
      ...f,
      files: f.files.includes(name) ? f.files.filter((n) => n !== name) : [...f.files, name],
    }));
  };

  const pickFileMode = () => {
    set("source", "file");
    if (form.files.length === 0 && wordlists.length > 0) {
      const preferred = wordlists.find((w) => w.name === "admin-panels.txt") ?? wordlists[0];
      set("files", [preferred.name]);
    }
  };

  const downloadLog = () => {
    const text = results.map((r) => `${lineText(r)}${r.excerpt ? "  - " + r.excerpt : ""}`).join("\n");
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `hammer-${(selectedJob?.name || "job").replace(/\s+/g, "-")}.log`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const pct = jobView ? Math.min(100, Math.round((jobView.done / Math.max(1, jobView.total)) * 100)) : 0;
  const running = jobView?.status === "running";

  return (
    <>
      <header className="page-head">
        <div>
          <h2>Hammer</h2>
          <p className="muted small hammer-intro">
            ffuf-style content discovery, the operator owns the throttle.
            Results are records - promote a hit to make it a finding.{" "}
            <span className="mono muted">FUZZ</span> marks the injection point;
            it can appear anywhere in the URL.
          </p>
        </div>
      </header>

      <div className="hammer-split">
        {/* ---- launch form ---- */}
        <div className="panel panel-pad hammer-form">
          <div className="scanbar hammer-launch">
            <input
              type="text"
              aria-label="Target URL with FUZZ injection point"
              value={form.url}
              onChange={(e) => set("url", e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter" && !busy) void launch(); }}
              placeholder="https://your-target.example/FUZZ"
            />
            <button className="btn-go" disabled={busy} onClick={() => void launch()}>
              {busy ? "Launching…" : "Launch"}
            </button>
            {running && (
              <button className="btn-stop" onClick={() => void stop(jobView!.id)}>Stop</button>
            )}
          </div>
          {err && <p className="mono small hammer-err">{err}</p>}

          <div className="form-group">
            <div className="form-group-title"><span>Job details</span><span className="rule" /></div>
            <div className="form-2">
              <label className="set-card-label">
                Name
                <input className="mono" value={form.name} onChange={(e) => set("name", e.target.value)}
                  placeholder="common paths" />
              </label>
              <label className="set-card-label">
                Method
                <Select value={form.method} onChange={(v) => set("method", v)}
                  options={["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => ({ value: m, label: m }))}
                  style={{ width: "100%" }} />
              </label>
              <label className="set-card-label">
                Mode
                <Select value={form.mode} onChange={(v) => set("mode", v)} options={MODES} style={{ width: "100%" }} />
              </label>
              <label className="set-card-label">
                Linked scan (promotion target)
                <Select value={form.scanID} onChange={(v) => set("scanID", v)} options={scanOptions} style={{ width: "100%" }} />
              </label>
            </div>
          </div>

          <div className="form-group">
            <div className="form-group-title">
              <span>Wordlist</span>
              <span className="form-group-meta">
                {form.source === "file"
                  ? `${form.files.length} selected · ~${selectedWords} words`
                  : `${inlineWords.length} words`}
              </span>
              <span className="rule" />
              {form.source === "file" && (
                <span className="form-group-actions">
                  <button type="button" className="btn-go compact"
                    onClick={() => set("files", wordlists.map((w) => w.name))}>All</button>
                  <button type="button" className="btn-secondary compact"
                    onClick={() => set("files", [])}>None</button>
                </span>
              )}
            </div>
            <div className="seg">
              <button type="button" className={form.source === "inline" ? "on" : ""}
                onClick={() => set("source", "inline")}>Inline words</button>
              <button type="button" className={form.source === "file" ? "on" : ""}
                onClick={pickFileMode}>Drop folder</button>
            </div>

            {form.source === "inline" ? (
              <label className="set-card-label">
                One word per line (# comments ignored)
                <textarea className="mono" rows={6} value={form.words}
                  onChange={(e) => set("words", e.target.value)}
                  placeholder={"login\nbackup\nconfig\nassets"}
                  style={{ fontSize: 12, width: "100%", resize: "vertical" }} />
              </label>
            ) : (
              <>
                <div className="wl-picker">
                  {wordlists.length === 0 && (
                    <p className="empty-note">the drop folder is empty - upload a .txt below</p>
                  )}
                  {wordlists.map((w) => {
                    const on = form.files.includes(w.name);
                    return (
                      <label key={w.name} className={`wl-row ${on ? "on" : ""}`}>
                        <input type="checkbox" checked={on} onChange={() => toggleFile(w.name)} />
                        <span className="wl-name mono">{w.name}</span>
                        <span className="wl-count mono">{w.lines}</span>
                      </label>
                    );
                  })}
                </div>
                <div className="wl-actions">
                  <input type="file" accept=".txt" className="mono"
                    title="add a new list to the drop folder"
                    onChange={(e) => { const f = e.target.files?.[0]; if (f) void uploadFile(f); }} />
                  {wordlistDir && (
                    <span className="mono muted small">drop folder: {wordlistDir}</span>
                  )}
                </div>
              </>
            )}

            <label className="set-card-label" style={{ marginTop: 12 }}>
              <span className="field-head">
                <span>Extensions (-e, comma separated)</span>
                <button type="button" className="btn-ghost small"
                  onClick={(e) => { e.preventDefault(); set("extensions", COMMON_EXTENSIONS); }}
                  title="fill the shipped extension preset">common preset</button>
              </span>
              <input className="mono" value={form.extensions} onChange={(e) => set("extensions", e.target.value)}
                placeholder=".php,.bak" />
            </label>
          </div>

          <div className="form-group">
            <div className="form-group-title"><span>Throughput &amp; matching</span><span className="rule" /></div>
            <div className="form-3">
              <label className="set-card-label">
                Threads (-t)
                <input className="mono" type="number" min={1} max={200} value={form.threads}
                  onChange={(e) => set("threads", Math.max(1, Number(e.target.value) || 1))} />
              </label>
              <label className="set-card-label">
                Rate/sec (-rate, 0 = unlimited)
                <input className="mono" type="number" min={0} step="0.5" value={form.rate}
                  onChange={(e) => set("rate", Math.max(0, Number(e.target.value) || 0))} />
              </label>
              <label className="set-card-label">
                Match status (-mc)
                <input className="mono" value={form.matchStatus} onChange={(e) => set("matchStatus", e.target.value)}
                  placeholder="200,301 (empty = all)" />
              </label>
            </div>

            <div className="toggle-row">
              <label className="set-toggle">
                <input type="checkbox" checked={form.autocalibrate} onChange={(e) => set("autocalibrate", e.target.checked)} />
                Auto-calibrate (-ac)
              </label>
              <label className="set-toggle">
                <input type="checkbox" checked={form.followRedirects} onChange={(e) => set("followRedirects", e.target.checked)} />
                Follow redirects (-r)
              </label>
              <label className="set-toggle">
                <input type="checkbox" checked={form.insecure} onChange={(e) => set("insecure", e.target.checked)} />
                Skip TLS verify (-k)
              </label>
            </div>

            <details className="advanced">
              <summary>Advanced - recursion</summary>
              <div className="form-2" style={{ marginTop: 12 }}>
                <label className="set-card-label">
                  Recursion depth (0 = off)
                  <input className="mono" type="number" min={0} max={5}
                    value={form.recursion ? form.recursionDepth : 0}
                    onChange={(e) => {
                      const d = Math.max(0, Number(e.target.value) || 0);
                      setForm((f) => ({ ...f, recursion: d > 0, recursionDepth: d || 2 }));
                    }} />
                </label>
                <label className="set-card-label">
                  Recursion strategy
                  <Select value={form.recursionStrategy} onChange={(v) => set("recursionStrategy", v)}
                    options={[
                      { value: "default", label: "Directories (path ends in /)" },
                      { value: "redirect", label: "Follow redirects" },
                    ]} style={{ width: "100%" }} />
                </label>
              </div>
            </details>
          </div>
        </div>

        {/* ---- live terminal ---- */}
        <div className="hammer-live">
          <div className="term-wrap">
            <div className="term-bar hammer-term-bar">
              <div className="hammer-job-select">
                <Select value={selected} onChange={setSelected} options={jobOptions}
                  placeholder={jobs.length === 0 ? "no jobs yet" : "- pick a job -"} style={{ width: "100%" }} />
              </div>
              {jobView && <span className={STATUS_CHIP[jobView.status] || "chip"}>{jobView.status}</span>}
              <span className="hammer-term-actions">
                {running && <button className="btn-stop small" onClick={() => void stop(jobView!.id)}>Stop</button>}
                {jobView && (
                  <button className="btn-ghost small" onClick={() => void remove(jobView.id)}>Delete</button>
                )}
              </span>
            </div>
            <div className="hammer-term-stats-row mono muted small">
              {jobView
                ? `${jobView.done}/${jobView.total} · ${counts.matched} matched · ${jobView.errors} err · ${fmtElapsed(jobView.started_at, jobView.finished_at, clock)} · ${jobView.threads}t · ${jobView.rate > 0 ? jobView.rate + "/s" : "unlimited"}`
                : "idle - launch a job to start the stream"}
            </div>

            <div className="hammer-progress">
              <div className="bar"><i style={{ width: `${pct}%` }} /></div>
            </div>

            <div className="term-bar hammer-term-tools">
              <div className="pill-row">
                {TERM_FILTERS.map((f) => (
                  <button key={f} className={`pill ${termFilter === f ? "on" : ""}`}
                    onClick={() => setTermFilter(f)}>{f}</button>
                ))}
              </div>
              <span style={{ flex: 1 }} />
              <span className="muted small hammer-term-count">
                {termRows.length} line{termRows.length === 1 ? "" : "s"}
                {!autoScroll && <span className="chip warn" style={{ marginLeft: 8 }}>paused</span>}
              </span>
              <span className="hammer-term-tools-actions">
                <button className="btn-ghost small" onClick={() => setAutoScroll((v) => !v)}>
                  {autoScroll ? "⏸ autoscroll" : "▶ resume"}
                </button>
                <button className="btn-ghost small" onClick={() => setResults([])}>clear</button>
                <button className="btn-ghost small" onClick={downloadLog} disabled={results.length === 0}>download .log</button>
              </span>
            </div>

            <div className={`term term-live hammer-term ${jobView ? "" : "is-idle"}`} ref={termRef} onScroll={onTermScroll}>
              {!jobView && (
                <div className="term-row ln-muted">
                  <span className="term-text">select a job above or launch one - every request streams here</span>
                </div>
              )}
              {jobView && termRows.length === 0 && (
                <div className="term-row ln-muted">
                  <span className="term-text">
                    {running ? "waiting for the first response…" : "no lines in this view"}
                  </span>
                </div>
              )}
              {termRows.map((r) => (
                <div key={r.id} className={`term-row ${statusClass(r)} ${r.matched ? "ln-hit" : ""}`}
                  title={r.url + (r.excerpt ? "\n" + r.excerpt : "")}>
                  <span className="ln-pos">{String(r.position).padStart(5, "0")}</span>
                  <span className="ln-code">{r.status === 0 ? "ERR" : r.status}</span>
                  <span className="ln-url">{displayURL(r.url, origin)}</span>
                  <span className="ln-meta">
                    {r.status === 0 ? "transport" : `${fmtBytes(r.size)} ${r.words}w ${r.lines}l ${r.time_ms}ms`}
                  </span>
                  {r.matched && <span className="ln-hit-tag">HIT</span>}
                  {r.status === 0 && r.excerpt && <span className="ln-errmsg">{r.excerpt}</span>}
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* ---- results (promotion + export) ---- */}
      {selectedJob && (
        <div className="panel hammer-results">
          <div className="hammer-results-head">
            <h3 className="sect">Results - {selectedJob.name || selectedJob.id.slice(0, 8)}</h3>
            <span className="mono muted small">{counts.matched} matched / {counts.total} records</span>
            <label className="set-toggle" style={{ marginLeft: "auto" }}>
              <input type="checkbox" checked={matchedOnly} onChange={(e) => setMatchedOnly(e.target.checked)} />
              matched only
            </label>
            <button
              className="btn-ghost small"
              onClick={loadAll}
              disabled={loadingAll || !selectedJob || selectedJob.status === "running"}
              title="Fetch all records from the API (bypasses the live terminal's 800-row window)"
            >
              {loadingAll ? "Loading…" : "Load all"}
            </button>
            <span className="small">
              <a className="btn-ghost small" href={authedURL(`/api/hammer/jobs/${selectedJob.id}/export?format=json`)} download>JSON</a>{" "}
              <a className="btn-ghost small" href={authedURL(`/api/hammer/jobs/${selectedJob.id}/export?format=csv`)} download>CSV</a>{" "}
              <a className="btn-ghost small" href={authedURL(`/api/hammer/jobs/${selectedJob.id}/export?format=md`)} download>MD</a>
            </span>
          </div>
          {visible.length === 0 ? (
            <p className="empty-note">
              {selectedJob.status === "running" ? "firing - lines appear here as records land" : "no rows in this window"}
            </p>
          ) : (
            <div className="hammer-results-scroll">
              <table>
                <thead>
                  <tr>
                    <th className="num">#</th>
                    <th>URL</th>
                    <th className="num">Status</th>
                    <th className="num">Size</th>
                    <th className="num">Words</th>
                    <th className="num">ms</th>
                    <th className="num" />
                  </tr>
                </thead>
                <tbody>
                  {visible.map((r) => (
                    <tr key={r.id} className={r.matched ? "row-hit" : ""}
                      title={r.excerpt || r.location || ""}>
                      <td className="mono muted num">{r.position}</td>
                      <td className="mono hammer-url">{r.url}</td>
                      <td className="mono num">
                        {r.status === 0 ? <span className="chip err">ERR</span> : r.status}
                      </td>
                      <td className="mono num">{r.size}</td>
                      <td className="mono num">{r.words}</td>
                      <td className="mono muted num">{r.time_ms}</td>
                      <td className="num">
                        {r.matched && selectedJob.scan_id && (
                          <button className="btn-ghost small" onClick={() => void promote(r)}>Promote</button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {selectedJob && !selectedJob.scan_id && counts.matched > 0 && (
            <p className="empty-note">
              launched without a linked scan - promotion needs one; relaunch with a scan selected.
            </p>
          )}
        </div>
      )}
    </>
  );
}
