import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, authedURL, type HammerJob, type HammerResultRow, type HammerWordlistFile, type Scan } from "../api";
import { showToast } from "../components/toast";
import { Select } from "../components/select";

// HAMMER (v4.5): the ffuf-style content-discovery workbench. The operator
// owns the throttle (threads default 40, rate 0 = unlimited); results are
// RECORDS — promotion to a finding is an explicit per-result action, the
// engine never reports on its own.

const MODES = [
  { value: "clusterbomb", label: "Clusterbomb — every combination" },
  { value: "pitchfork", label: "Pitchfork — lists paired by index" },
  { value: "sniper", label: "Sniper — one word, every position" },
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
  file: string;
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
  file: "",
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

export function HammerScreen(props: { scans: Scan[] }) {
  const [form, setForm] = useState<FormState>(INITIAL);
  const [jobs, setJobs] = useState<HammerJob[]>([]);
  const [selected, setSelected] = useState<string>("");
  const [results, setResults] = useState<HammerResultRow[]>([]);
  const [matchedOnly, setMatchedOnly] = useState(false);
  const [counts, setCounts] = useState<{ matched: number; total: number }>({ matched: 0, total: 0 });
  const [wordlists, setWordlists] = useState<HammerWordlistFile[]>([]);
  const [wordlistDir, setWordlistDir] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const sinceRef = useRef(0);

  const set = <K extends keyof FormState>(k: K, v: FormState[K]) => setForm((f) => ({ ...f, [k]: v }));
  const selectedJob = jobs.find((j) => j.id === selected) ?? null;

  const refreshJobs = useCallback(async () => {
    const out = await api.hammerJobs().catch(() => null);
    if (out?.jobs) setJobs(out.jobs);
  }, []);

  const refreshWordlists = useCallback(async () => {
    const out = await api.hammerWordlists().catch(() => null);
    if (out?.wordlists) {
      setWordlists(out.wordlists);
      setWordlistDir(out.dir);
      // default the picker to a sensible starter once the list lands
      setForm((f) => {
        if (f.source === "file" && !f.file && out.wordlists!.length > 0) {
          return { ...f, file: out.wordlists![0].name };
        }
        return f;
      });
    }
  }, []);

  useEffect(() => { void refreshJobs(); void refreshWordlists(); }, [refreshJobs, refreshWordlists]);

  // poll the selected job while it runs: append new results via the
  // since-cursor so the table grows live; stop when the job settles
  useEffect(() => {
    if (!selected) { setResults([]); setCounts({ matched: 0, total: 0 }); return; }
    let alive = true;
    sinceRef.current = 0;
    setResults([]);
    const tick = async () => {
      const out = await api.hammerJob(selected, `?since=${sinceRef.current}`).catch(() => null);
      if (!alive || !out) return;
      if (out.results?.length) {
        sinceRef.current = Math.max(sinceRef.current, ...out.results.map((r) => r.id));
        setResults((cur) => [...cur, ...out.results!]);
      }
      setCounts({ matched: out.matched_count, total: out.total_count });
      if (out.job.status !== "running") void refreshJobs();
    };
    void tick();
    const iv = window.setInterval(() => { void tick(); }, 1000);
    return () => { alive = false; window.clearInterval(iv); };
  }, [selected, refreshJobs]);

  const launch = async () => {
    setErr("");
    if (!form.url.trim()) { setErr("a URL template is required (FUZZ marks the position)"); return; }
    // inline words come from the textarea; file mode names a list from the
    // drop folder — the server reads the words itself (lists dropped into
    // the folder are launchable without pasting)
    const wordlists = form.source === "inline"
      ? [{ keyword: "FUZZ", name: "inline", words: parseWords(form.words) }]
      : [{ keyword: "FUZZ", name: form.file, path: form.file, words: [] }];
    if (form.source === "inline" && wordlists[0].words.length === 0) {
      setErr("the wordlist is empty");
      return;
    }
    if (form.source === "file" && !form.file) {
      setErr("pick a wordlist from the drop folder (or upload one)");
      return;
    }
    setBusy(true);
    try {
      const job = await api.launchHammer({
        name: form.name.trim() || "hammer",
        target: form.url.trim(),
        template: { method: form.method, url: form.url.trim() },
        wordlists,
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

  const visible = useMemo(
    () => (matchedOnly ? results.filter((r) => r.matched) : results),
    [results, matchedOnly],
  );

  const uploadFile = async (file: globalThis.File) => {
    const text = await file.text();
    const count = text.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#")).length;
    if (count === 0) { showToast("the file has no usable words"); return; }
    try {
      await api.uploadHammerWordlist(file.name, text);
      await refreshWordlists();
      set("file", file.name);
      set("source", "file");
      showToast(`wordlist ${file.name} stored (${count} words)`);
    } catch (e) { showToast(String(e instanceof Error ? e.message : e)); }
  };

  const scanOptions = useMemo(() => [
    { value: "", label: "— none (records only) —" },
    ...props.scans.slice(0, 20).map((s) => ({
      value: s.id,
      label: `${s.target.slice(0, 40)} · ${s.mission || s.mode} · ${s.id.slice(0, 8)}`,
    })),
  ], [props.scans]);

  return (
    <>
      <h2 className="sect">Hammer</h2>
      <p className="muted small" style={{ margin: "-6px 0 14px" }}>
        ffuf-style content discovery, the operator owns the throttle.
        Results are records — promote a hit to make it a finding.{" "}
        <span className="mono muted">FUZZ</span> marks the injection point;
        it can appear anywhere in the URL.
      </p>

      {/* launch panel */}
      <div className="panel panel-pad" style={{ marginBottom: 16 }}>
        <div className="set-grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", alignItems: "end" }}>
          <div>
            <label className="set-card-label">Name</label>
            <input className="mono" value={form.name} onChange={(e) => set("name", e.target.value)}
              placeholder="admin dirs" style={{ width: "100%" }} />
          </div>
          <div style={{ gridColumn: "span 2" }}>
            <label className="set-card-label">URL template</label>
            <input className="mono" value={form.url} onChange={(e) => set("url", e.target.value)}
              placeholder="https://target.example/FUZZ" style={{ width: "100%" }} />
          </div>
          <div>
            <label className="set-card-label">Method</label>
            <Select value={form.method} onChange={(v) => set("method", v)}
              options={["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => ({ value: m, label: m }))} />
          </div>
          <div>
            <label className="set-card-label">Mode</label>
            <Select value={form.mode} onChange={(v) => set("mode", v)} options={MODES} />
          </div>
        </div>

        <div className="set-grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", alignItems: "end", marginTop: 12 }}>
          <div>
            <label className="set-card-label">Wordlist source</label>
            <Select value={form.source} onChange={(v) => set("source", v as FormState["source"])}
              options={[{ value: "inline", label: "Inline words" }, { value: "file", label: "Uploaded file (CLI use)" }]} />
          </div>
          <div>
            <label className="set-card-label">Threads (-t, default 40)</label>
            <input className="mono" type="number" min={1} max={200} value={form.threads}
              onChange={(e) => set("threads", Math.max(1, Number(e.target.value) || 1))} style={{ width: "100%" }} />
          </div>
          <div>
            <label className="set-card-label">Rate/sec (-rate, 0 = unlimited)</label>
            <input className="mono" type="number" min={0} step="0.5" value={form.rate}
              onChange={(e) => set("rate", Math.max(0, Number(e.target.value) || 0))} style={{ width: "100%" }} />
          </div>
          <div>
            <label className="set-card-label">
              Extensions (-e, comma separated)
              <button type="button" className="btn-ghost small" style={{ marginLeft: 8 }}
                onClick={() => set("extensions", COMMON_EXTENSIONS)} title="fill the shipped extension preset">
                common preset
              </button>
            </label>
            <input className="mono" value={form.extensions} onChange={(e) => set("extensions", e.target.value)}
              placeholder=".php,.bak" style={{ width: "100%" }} />
          </div>
          <div>
            <label className="set-card-label">Match status (-mc)</label>
            <input className="mono" value={form.matchStatus} onChange={(e) => set("matchStatus", e.target.value)}
              placeholder="200,301 (empty = everything)" style={{ width: "100%" }} />
          </div>
        </div>

        {form.source === "inline" ? (
          <div style={{ marginTop: 12 }}>
            <label className="set-card-label">Words (one per line)</label>
            <textarea className="mono" rows={6} value={form.words} onChange={(e) => set("words", e.target.value)}
              placeholder={"admin\nbackup\n.git\nconfig"} style={{ fontSize: 12, width: "100%", resize: "vertical" }} />
          </div>
        ) : (
          <div style={{ marginTop: 12 }}>
            <label className="set-card-label">Wordlist from the drop folder</label>
            <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
              <div style={{ minWidth: 260 }}>
                <Select value={form.file} onChange={(v) => set("file", v)}
                  options={wordlists.map((w) => ({ value: w.name, label: `${w.name} (${w.lines} words)` }))}
                  placeholder={wordlists.length === 0 ? "drop folder is empty" : "- pick a list -"} />
              </div>
              <input type="file" accept=".txt" className="mono" style={{ fontSize: 12 }}
                title="add a new list to the drop folder"
                onChange={(e) => { const f = e.target.files?.[0]; if (f) void uploadFile(f); }} />
            </div>
            {wordlistDir && (
              <p className="mono muted small" style={{ margin: "6px 0 0" }}>
                drop folder: {wordlistDir} — drop any .txt there (one word per line) and it appears here
              </p>
            )}
          </div>
        )}

        <div className="set-grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", alignItems: "end", marginTop: 12 }}>
          <div>
            <label className="set-card-label">Linked scan (promotion target)</label>
            <Select value={form.scanID} onChange={(v) => set("scanID", v)} options={scanOptions} />
          </div>
          <div>
            <label className="set-card-label">Recursion depth (0 = off)</label>
            <input className="mono" type="number" min={0} max={5} value={form.recursion ? form.recursionDepth : 0}
              onChange={(e) => { const d = Math.max(0, Number(e.target.value) || 0); setForm((f) => ({ ...f, recursion: d > 0, recursionDepth: d || 2 })); }}
              style={{ width: "100%" }} />
          </div>
          <div>
            <label className="set-card-label">Recursion strategy</label>
            <Select value={form.recursionStrategy} onChange={(v) => set("recursionStrategy", v)}
              options={[
                { value: "default", label: "Directories (path ends in /)" },
                { value: "redirect", label: "Follow redirects" },
              ]} />
          </div>
        </div>

        <div style={{ display: "flex", flexWrap: "wrap", gap: 16, marginTop: 12 }}>
          <label className="set-toggle">
            <input type="checkbox" checked={form.autocalibrate} onChange={(e) => set("autocalibrate", e.target.checked)} />
            Auto-calibrate filters (-ac)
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

        <div className="scanbar" style={{ marginTop: 14 }}>
          <button className="btn-go" disabled={busy} onClick={() => void launch()}>
            {busy ? "Launching…" : "Launch"}
          </button>
          {selectedJob?.status === "running" && (
            <button className="btn-stop" onClick={() => void stop(selectedJob.id)}>Stop</button>
          )}
          {err && <span className="mono small" style={{ color: "var(--crit)" }}>{err}</span>}
        </div>
      </div>

      {/* job history */}
      <div className="panel" style={{ padding: "8px 12px", marginBottom: 12 }}>
        <b className="small">Jobs</b>
        {jobs.length === 0 ? (
          <p className="muted small" style={{ margin: "6px 0 0" }}>No HAMMER jobs yet.</p>
        ) : (
          <table style={{ width: "100%", marginTop: 6, borderCollapse: "collapse" }}>
            <thead>
              <tr className="muted small">
                <th style={{ textAlign: "left", padding: "4px 8px" }}>Name</th>
                <th style={{ textAlign: "left", padding: "4px 8px" }}>Target</th>
                <th style={{ textAlign: "left", padding: "4px 8px" }}>Status</th>
                <th style={{ textAlign: "right", padding: "4px 8px" }}>Progress</th>
                <th style={{ textAlign: "right", padding: "4px 8px" }}>Errors</th>
                <th style={{ textAlign: "right", padding: "4px 8px" }}></th>
              </tr>
            </thead>
            <tbody>
              {jobs.map((j) => (
                <tr key={j.id} onClick={() => setSelected(j.id)}
                  style={{ cursor: "pointer", background: j.id === selected ? "var(--glass-soft)" : "transparent" }}>
                  <td className="mono" style={{ padding: "4px 8px" }}>{j.name || j.id.slice(0, 8)}</td>
                  <td className="mono muted" style={{ padding: "4px 8px", maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{j.target}</td>
                  <td style={{ padding: "4px 8px" }}><span className={STATUS_CHIP[j.status] || "chip"}>{j.status}</span></td>
                  <td className="mono" style={{ padding: "4px 8px", textAlign: "right" }}>{j.done}/{j.total}</td>
                  <td className="mono" style={{ padding: "4px 8px", textAlign: "right", color: j.errors > 0 ? "var(--warn)" : undefined }}>{j.errors}</td>
                  <td style={{ padding: "4px 8px", textAlign: "right", whiteSpace: "nowrap" }}>
                    {j.status === "running" && (
                      <button className="btn-stop" style={{ marginRight: 6 }} onClick={(e) => { e.stopPropagation(); void stop(j.id); }}>Stop</button>
                    )}
                    <button className="btn-ghost small" onClick={(e) => { e.stopPropagation(); void remove(j.id); }}>Delete</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* results for the selected job */}
      {selectedJob && (
        <div className="panel" style={{ padding: "8px 12px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
            <b className="small">Results — {selectedJob.name || selectedJob.id.slice(0, 8)}</b>
            <span className="mono muted small">{counts.matched} matched / {counts.total} total</span>
            <label className="set-toggle" style={{ marginLeft: "auto" }}>
              <input type="checkbox" checked={matchedOnly} onChange={(e) => setMatchedOnly(e.target.checked)} />
              matched only
            </label>
            <span className="small">
              <a className="btn-ghost small" href={authedURL(`/api/hammer/jobs/${selectedJob.id}/export?format=json`)} download>JSON</a>{" "}
              <a className="btn-ghost small" href={authedURL(`/api/hammer/jobs/${selectedJob.id}/export?format=csv`)} download style={{ marginLeft: 6 }}>CSV</a>{" "}
              <a className="btn-ghost small" href={authedURL(`/api/hammer/jobs/${selectedJob.id}/export?format=md`)} download style={{ marginLeft: 6 }}>MD</a>
            </span>
          </div>
          {visible.length === 0 ? (
            <p className="muted small" style={{ margin: "8px 0 0" }}>
              {selectedJob.status === "running" ? "firing…" : "no rows in this window"}
            </p>
          ) : (
            <div style={{ maxHeight: 420, overflow: "auto", marginTop: 8 }}>
              <table style={{ width: "100%", borderCollapse: "collapse" }}>
                <thead>
                  <tr className="muted small">
                    <th style={{ textAlign: "right", padding: "4px 8px" }}>#</th>
                    <th style={{ textAlign: "left", padding: "4px 8px" }}>URL</th>
                    <th style={{ textAlign: "right", padding: "4px 8px" }}>Status</th>
                    <th style={{ textAlign: "right", padding: "4px 8px" }}>Size</th>
                    <th style={{ textAlign: "right", padding: "4px 8px" }}>Words</th>
                    <th style={{ textAlign: "right", padding: "4px 8px" }}>ms</th>
                    <th style={{ textAlign: "right", padding: "4px 8px" }}></th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((r) => (
                    <tr key={r.id} title={r.excerpt || r.location || ""}
                      style={{ background: r.matched ? "var(--glass-soft)" : "transparent", opacity: r.matched ? 1 : 0.72 }}>
                      <td className="mono muted" style={{ padding: "4px 8px", textAlign: "right" }}>{r.position}</td>
                      <td className="mono" style={{ padding: "4px 8px", maxWidth: 420, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{r.url}</td>
                      <td className="mono" style={{ padding: "4px 8px", textAlign: "right" }}>{r.status}</td>
                      <td className="mono" style={{ padding: "4px 8px", textAlign: "right" }}>{r.size}</td>
                      <td className="mono" style={{ padding: "4px 8px", textAlign: "right" }}>{r.words}</td>
                      <td className="mono muted" style={{ padding: "4px 8px", textAlign: "right" }}>{r.time_ms}</td>
                      <td style={{ padding: "4px 8px", textAlign: "right" }}>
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
            <p className="muted small" style={{ margin: "8px 0 0" }}>
              launched without a linked scan — promotion needs one; relaunch with a scan selected.
            </p>
          )}
        </div>
      )}
    </>
  );
}
