import { useEffect, useState } from "react";
import { confirmDelete } from "../components/confirm";
import { useKept } from "../hooks/useKept";
import { api, type AgentLogRow, type AgentPendingProbe, type AgentRunJob, type AIResolve, type AnalysisJob, type Finding, type NextStepPlan, type Scan } from "../api";
import { Select } from "../components/select";
import { showToast } from "../components/toast";

// AI analyst screen (phases 1-6a passes in one place). Each pass is a
// separate sub-tab with its own run controls, so the findings header stays
// calm. Everything here is advisory: the engine's verdict/severity/confidence
// are shown side by side and never modified. The Agent pass is the one thing
// that sends requests - GET-only, capped, stoppable.

type Pass = "triage" | "deep" | "plan" | "agent";

const PASSES: Array<{ key: Pass; label: string; icon: string; blurb: string }> = [
  {
    key: "triage",
    label: "Triage",
    icon: "✦",
    blurb: "Quick pass with {fast} over the suspected + inconclusive findings. Fast, always-on.",
  },
  {
    key: "deep",
    label: "Deep review",
    icon: "✦✦",
    blurb: "Re-reads the same findings with {deep} - better judgment, slower. Best as a batch when you are not watching.",
  },
  {
    key: "plan",
    label: "Planner",
    icon: "🗺",
    blurb: "Reads all findings + the target model and suggests up to 6 manual next steps. Nothing runs automatically.",
  },
  {
    key: "agent",
    label: "Agent",
    icon: "🤖",
    blurb: "The model directs a GET-only exploration: it proposes one request at a time, a dispatcher validates it, and it is sent and logged. Capped, stoppable.",
  },
];

const ASSESS_CHIP: Record<string, string> = {
  likely_real: "chip high",
  needs_manual: "chip med",
  likely_fp: "chip low",
};

export function AIScreen(props: {
  scans: Scan[];
  activeScanId: string | null;
  onOpenFindings: (scanId: string) => void;
  onOpenAgents: () => void;
}) {
  const [scanId, setScanId] = useState(props.activeScanId ?? "");
  useEffect(() => {
    if (props.activeScanId) setScanId(props.activeScanId);
  }, [props.activeScanId]);

  const [pass, setPass] = useKept<Pass>("ai.pass", "triage");
  const [findings, setFindings] = useState<Finding[]>([]);
  const [job, setJob] = useState<AnalysisJob | null>(null);
  const [all, setAll] = useKept("ai.all", false);
  const [force, setForce] = useKept("ai.force", false);

  const [plan, setPlan] = useState<NextStepPlan | null>(null);
  const [planBusy, setPlanBusy] = useState(false);

  // agent (phase 6a/6b): the one pass that sends real requests
  const [agentJob, setAgentJob] = useState<AgentRunJob | null>(null);
  const [agentLog, setAgentLog] = useState<AgentLogRow[]>([]);
  const [agentSummary, setAgentSummary] = useState("");
  const [agentSteps, setAgentSteps] = useKept("ai.agentSteps", 25);
  const [agentWrites, setAgentWrites] = useKept("ai.agentWrites", false);
  const [agentApproveEach, setAgentApproveEach] = useKept("ai.agentApproveEach", true);
  const [agentPending, setAgentPending] = useState<AgentPendingProbe | null>(null);

  // Which model the passes will ACTUALLY use. /api/ai/resolve is the
  // authority - the profile chain first (any provider, starred profile
  // active), the Local AI config second - so these labels can never drift
  // from the LLM screen or claim a hardcoded size like "(4B)" again.
  const [resolved, setResolved] = useState<AIResolve | null>(null);
  // Deep-pass detail: the Local AI config may name a separate deep-review
  // model; a profile chain serves both passes with the same chain.
  const [deepModel, setDeepModel] = useState<string>("");
  useEffect(() => {
    let alive = true;
    api.aiResolve()
      .then((r) => { if (alive) setResolved(r); })
      .catch(() => { /* generic wording stands in */ });
    api.llmConfig()
      .then((r) => { if (alive) setDeepModel(r.config.deep_review_model?.trim() ?? ""); })
      .catch(() => {});
    return () => { alive = false; };
  }, []);

  const deep = pass === "deep";
  const fastModel = resolved?.model?.trim() ?? "";
  const deepName = resolved?.source === "local-config" && deepModel ? deepModel : fastModel;
  const passes = PASSES.map((p) => ({
    ...p,
    blurb: p.blurb
      .replace("{fast}", fastModel || "the configured model")
      .replace("{deep}", deepName || "the deep-review model"),
  }));
  const activeScan = props.scans.find((s) => s.id === scanId);

  const load = async (id: string) => {
    try {
      const [fs, ann, pl, ag] = await Promise.all([
        api.listFindings(id),
        api.scanAnalysis(id),
        api.scanPlan(id),
        api.scanAgent(id),
      ]);
      setFindings(fs);
      setJob(ann.job);
      setPlan(pl.plan);
      setAgentJob(ag.job);
      setAgentLog(ag.log ?? []);
      setAgentSummary(ag.summary ?? "");
      setAgentPending(ag.pending ?? null);
    } catch { /* scan may be gone */ }
  };

  useEffect(() => {
    if (scanId) void load(scanId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanId]);

  // poll while an analysis job is live
  useEffect(() => {
    const active = job && (job.state === "queued" || job.state === "running");
    if (!active || !scanId) return;
    const timer = window.setInterval(async () => {
      try {
        const [fs, ann] = await Promise.all([api.listFindings(scanId), api.scanAnalysis(scanId)]);
        setFindings(fs);
        setJob(ann.job);
        if (ann.job && ann.job.state !== "queued" && ann.job.state !== "running") {
          const res = ann.job.result;
          if (ann.job.state === "cancelled") {
            showToast(`analysis stopped - ${res?.analyzed ?? 0} annotation${(res?.analyzed ?? 0) === 1 ? "" : "s"} kept`, "info");
          } else if (ann.job.state === "error") {
            showToast(`local AI: ${ann.job.error ?? "analysis failed"}`, "err");
          } else if (res) {
            showToast(
              `local AI: ${res.analyzed} analyzed, ${res.skipped} skipped, ${res.failed} failed${res.stopped ? ` (stopped: ${res.stopped})` : ""}`,
              res.failed > 0 ? "info" : "ok",
            );
          }
        }
      } catch { /* transient: keep polling */ }
    }, 1500);
    return () => window.clearInterval(timer);
  }, [job, scanId]);

  const start = async (isDeep: boolean) => {
    if (!scanId) return;
    try {
      const j = await api.analyzeScan(scanId, { deep: isDeep, force: isDeep || force, all });
      setJob(j);
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  // ---- agent (phase 6a) ----

  const agentActive = Boolean(agentJob && (agentJob.state === "queued" || agentJob.state === "running"));

  // poll the agent while it runs: status, transcript, then the summary
  useEffect(() => {
    if (!agentActive || !scanId) return;
    const timer = window.setInterval(async () => {
      try {
        const r = await api.scanAgent(scanId);
        setAgentJob(r.job);
        setAgentLog(r.log ?? []);
        setAgentSummary(r.summary ?? "");
        setAgentPending(r.pending ?? null);
        if (r.job && r.job.state !== "queued" && r.job.state !== "running") {
          const res = r.job.result;
          if (r.job.state === "cancelled") {
            showToast(`agent stopped after ${res?.steps ?? 0} probes - the transcript is kept`, "info");
          } else if (r.job.state === "error") {
            showToast(`agent: ${r.job.error ?? "run failed"}`, "err");
          } else if (res) {
            showToast(`agent finished: ${res.steps} probes, ${res.discoveries} discovery findings`, res.discoveries > 0 ? "ok" : "info");
          }
        }
      } catch { /* transient: keep polling */ }
    }, 1500);
    return () => window.clearInterval(timer);
  }, [agentJob, scanId]);

  const startAgent = async () => {
    if (!scanId) return;
    try {
      const j = await api.startAgent(scanId, {
        max_steps: agentSteps,
        allow_writes: agentWrites,
        approve_each: agentApproveEach,
      });
      setAgentJob(j);
      showToast(agentWrites ? "agent started - write-enabled: every request is logged, writes await your approval" : "agent started - GET-only, every request is logged and visible below", "ok");
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  const decidePending = async (approve: boolean) => {
    if (!scanId) return;
    try {
      await api.approveAgent(scanId, approve);
      // optimistically clear the card; the poll will confirm the final state
      setAgentPending(null);
      if (!approve) showToast("probe declined - logged in the transcript", "info");
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  const stopAgent = async () => {
    if (!scanId) return;
    try {
      await api.stopAgent(scanId);
      showToast("stopping the agent - the transcript is kept", "info");
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  const clearAgent = async () => {
    if (!scanId || !(await confirmDelete("Clear the agent transcript?", "Its findings stay.", "Clear"))) return;
    try {
      await api.clearAgent(scanId);
      setAgentJob(null);
      setAgentLog([]);
      setAgentSummary("");
      showToast("agent transcript cleared - discovery findings (if any) stay as normal suspected findings", "ok");
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  const stopAnalysis = async () => {
    if (!scanId) return;
    try {
      await api.stopAnalysis(scanId);
      showToast("stopping - annotations made so far are kept", "info");
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  const clearAI = async () => {
    if (!scanId || !(await confirmDelete("Clear the AI notes on this scan?", "The findings stay.", "Clear"))) return;
    try {
      const { deleted } = await api.clearAnalysis(scanId);
      setJob(null);
      await load(scanId);
      showToast(`cleared ${deleted} AI annotation${deleted === 1 ? "" : "s"} - findings untouched`, "ok");
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  const makePlan = async () => {
    if (!scanId) return;
    setPlanBusy(true);
    try {
      setPlan(await api.generatePlan(scanId));
      showToast("next-step plan generated - advisory only, nothing runs automatically", "ok");
    } catch (e) {
      showToast(String(e), "err");
    } finally {
      setPlanBusy(false);
    }
  };

  const removePlan = async () => {
    if (!scanId || !(await confirmDelete("Clear the next-step plan?", "The findings stay.", "Clear"))) return;
    try {
      await api.clearPlan(scanId);
      setPlan(null);
      showToast("plan cleared - findings untouched", "ok");
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  const jobActive = Boolean(job && (job.state === "queued" || job.state === "running"));
  const analyzed = findings.filter((f) => f.analysis).length;
  const eligible = findings.filter((f) => f.verdict === "suspected" || f.verdict === "inconclusive").length;

  return (
    <>
      <header className="page-head">
        <div>
          <h2>AI analyst</h2>
          <p className="muted small">
            Advisory passes over stored evidence. The engine's verdict, severity and confidence are
            never modified - configure the models under <b>Settings → Local AI</b>.
          </p>
        </div>
      </header>

      {/* scan picker */}
      <div className="panel" style={{ padding: "10px 14px", marginBottom: 14, display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
        <label className="muted small" htmlFor="ai-scan-pick">Scan:</label>
        <Select id="ai-scan-pick" value={scanId} onChange={setScanId} style={{ maxWidth: 420 }}
          options={[
            { value: "", label: "- pick a scan -" },
            ...props.scans.map((s) => ({
              value: s.id,
              label: `${s.target} · ${s.status} · ${s.started_at ? new Date(s.started_at).toLocaleString() : ""}`,
            })),
          ]} />
        {activeScan && (
          <span className={`badge status-${activeScan.status}`}>{activeScan.status}</span>
        )}
        {scanId && (
          <span className="muted small mono" style={{ marginLeft: "auto" }}>
            {analyzed}/{findings.length} annotated · {eligible} eligible for triage
          </span>
        )}
      </div>

      {!scanId ? (
        <div className="panel soon">
          <p><b>No scan selected.</b></p>
          <p className="muted">Pick one above, or open one from History - the last opened scan is preselected.</p>
        </div>
      ) : (
        <div style={{ display: "flex", gap: 14, alignItems: "flex-start", flexWrap: "wrap" }}>
          {/* sub-sidebar: the passes */}
          <div className="panel" style={{ minWidth: 190, padding: 8, alignSelf: "stretch" }}>
            {passes.map((p) => (
              <div
                key={p.key}
                className={`nav-item ${pass === p.key ? "active" : ""}`}
                onClick={() => setPass(p.key)}
                title={p.blurb}
              >
                <span className="ic">{p.icon}</span>
                {p.label}
              </div>
            ))}
            <div style={{ borderTop: "1px solid var(--glass-border, #273449)", margin: "8px 0" }} />
            <button className="btn-back" style={{ width: "100%", padding: "5px 10px", fontSize: 12 }} onClick={() => void clearAI()}>
              Clear AI annotations
            </button>
          </div>

          {/* pass content */}
          <div style={{ flex: 1, minWidth: 320 }}>
            <div className="panel" style={{ padding: "12px 14px", marginBottom: 12 }}>
              <b>{passes.find((p) => p.key === pass)!.label}</b>
              <p className="muted small" style={{ margin: "4px 0 10px" }}>{passes.find((p) => p.key === pass)!.blurb}</p>

              {pass === "agent" ? (
                <>
                  <p className="muted small" style={{ margin: "0 0 10px" }}>
                    Tier 1 is <b>GET-only</b>: no forms, no logins, no state changes. Every probe is
                    logged below. Discoveries land as
                    <b> suspected</b> findings for your confirmation - never as verdicts.
                  </p>
                  <Switch
                    label="Write methods (tier 2)"
                    desc="Let the agent propose POST/PUT/PATCH/DELETE; every write is logged."
                    checked={agentWrites}
                    onChange={setAgentWrites}
                  />
                  {agentWrites && (
                    <Switch
                      label="Ask me before each write"
                      desc="The run pauses before every non-GET probe; you approve or decline it."
                      checked={agentApproveEach}
                      onChange={setAgentApproveEach}
                    />
                  )}
                  <label className="set-card-label" style={{ marginTop: 8, maxWidth: 260 }}>
                    Max probes (hard cap 60)
                    <input type="number" min={1} max={60} value={agentSteps}
                      onChange={(e) => setAgentSteps(Number(e.target.value))} />
                  </label>
                  <div className="pill-row" style={{ marginTop: 10 }}>
                    <button className="btn-primary" disabled={agentActive} onClick={() => void startAgent()}>
                      {agentActive ? "agent running…" : "🤖 Start agent"}
                    </button>
                    {agentActive && (
                      <button className="btn-back" onClick={() => void stopAgent()}>■ Stop</button>
                    )}
                    <button className="btn-back" onClick={() => void clearAgent()}>Clear transcript</button>
                    <button className="btn-back" onClick={() => props.onOpenFindings(scanId)}>Open findings</button>
                    <button className="btn-back" onClick={props.onOpenAgents} title="live terminal: watch the agents think and act">◉ Mission Control</button>
                  </div>
                  {agentJob?.state === "error" && (
                    <p className="muted small" style={{ marginTop: 8, color: "var(--warn, #d29922)" }}>last run failed: {agentJob.error}</p>
                  )}
                  {agentPending && (
                    <div className="panel" style={{ marginTop: 10, padding: "10px 14px", borderColor: "rgba(229,138,69,0.5)" }}>
                      <b className="small">⏸ Write probe awaiting your decision</b>
                      <pre className="evpre" style={{ margin: "6px 0" }}>{agentPending.method} {agentPending.url}</pre>
                      <p className="muted small" style={{ margin: "4px 0" }}>why: {agentPending.why}</p>
                      {agentPending.expect && <p className="muted small" style={{ margin: "4px 0" }}>expect: {agentPending.expect}</p>}
                      {agentPending.body && <pre className="evpre" style={{ margin: "6px 0" }}>{agentPending.body}</pre>}
                      <div className="pill-row" style={{ marginTop: 8 }}>
                        <button className="btn-primary" style={{ padding: "5px 12px", fontSize: 12 }} onClick={() => void decidePending(true)}>Approve &amp; send</button>
                        <button className="btn-back" style={{ padding: "5px 10px", fontSize: 12 }} onClick={() => void decidePending(false)}>Decline</button>
                      </div>
                    </div>
                  )}
                  {agentSummary && (
                    <div className="panel" style={{ marginTop: 12, padding: "10px 14px", borderColor: "rgba(91,155,213,0.4)" }}>
                      <b className="small">Campaign summary</b>
                      <p className="muted small" style={{ margin: "4px 0 0" }}>{agentSummary}</p>
                    </div>
                  )}
                  {agentLog.length > 0 && (
                    <div className="panel" style={{ marginTop: 12, maxHeight: 360, overflowY: "auto" }}>
                      <table>
                        <thead>
                          <tr><th>#</th><th>URL</th><th>Status</th><th>Why</th></tr>
                        </thead>
                        <tbody>
                          {agentLog.map((r) => (
                            <tr key={r.step}>
                              <td className="mono muted">{r.step}</td>
                              <td className="mono" style={{ maxWidth: 340, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{r.method} {r.url}</td>
                              <td className="mono">{r.error ? <span className="chip err" title={r.error}>err</span> : <span className={`chip ${r.status >= 200 && r.status < 400 ? "ok" : r.status >= 500 ? "err" : "info"}`}>{r.status || "-"}</span>}</td>
                              <td className="muted small" style={{ maxWidth: 240, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={r.snippet}>{r.why}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </>
              ) : pass !== "plan" ? (
                <>
                  <label className="perm mono" style={{ padding: 0 }}>
                    <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />
                    include vulnerable/filtered findings too
                  </label>
                  <label className="perm mono" style={{ padding: 0 }}>
                    <input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} />
                    re-analyze findings that already have an opinion
                  </label>
                  <div className="pill-row" style={{ marginTop: 10 }}>
                    <button className="btn-primary" disabled={jobActive}
                      onClick={() => void start(false)}>
                      {jobActive && !deep ? "working…" : `✦ Run triage${fastModel ? ` (${fastModel})` : ""}`}
                    </button>
                    <button className="btn-back" disabled={jobActive}
                      title="slower, better judgment - batch when idle"
                      onClick={() => void start(true)}>
                      {jobActive && deep ? "working…" : `✦✦ Run deep review${deepName ? ` (${deepName})` : ""}`}
                    </button>
                    <button className="btn-back" onClick={() => props.onOpenFindings(scanId)}>Open findings</button>
                  </div>
                  {jobActive && (
                    <div className="pill-row" style={{ marginTop: 8 }}>
                      <span className="muted small" style={{ alignSelf: "center" }}>
                        ✦ {job?.state} - one pass at a time (the analysis worker is shared). You can keep using the console.
                      </span>
                      <button className="btn-back" style={{ padding: "4px 10px", fontSize: 12 }}
                        title="cancel the running pass - annotations already made are kept"
                        onClick={() => void stopAnalysis()}>■ Stop</button>
                    </div>
                  )}
                  {job && !jobActive && job.result && (
                    <p className="muted small" style={{ marginTop: 8 }}>
                      last run: {job.result.analyzed} analyzed, {job.result.skipped} skipped, {job.result.failed} failed,
                      {" "}{job.result.tokens} tokens{job.result.stopped ? ` (stopped: ${job.result.stopped})` : ""}
                    </p>
                  )}
                  {job && job.state === "error" && (
                    <p className="muted small" style={{ marginTop: 8, color: "var(--warn, #d29922)" }}>last run failed: {job.error}</p>
                  )}
                </>
              ) : (
                <>
                  <div className="pill-row" style={{ marginTop: 4 }}>
                    <button className="btn-primary" disabled={planBusy} onClick={() => void makePlan()}>
                      {planBusy ? "planning…" : plan ? "✦ Regenerate plan" : "✦ Generate plan"}
                    </button>
                    {plan && <button className="btn-back" onClick={() => void removePlan()}>Clear plan</button>}
                  </div>
                  {plan ? (
                    <div style={{ marginTop: 12 }}>
                      {plan.summary && <p style={{ marginTop: 0 }}>{plan.summary}</p>}
                      <ol style={{ margin: "6px 0 0", paddingLeft: 20 }}>
                        {[...plan.steps].sort((a, b) => b.priority - a.priority).map((s, i) => (
                          <li key={i} style={{ marginBottom: 8 }}>
                            <b>{s.title}</b> <span className={`chip ${s.priority >= 4 ? "high" : s.priority >= 3 ? "med" : "low"}`}>p{s.priority}</span>
                            {s.focus && <span className="mono muted small" style={{ marginLeft: 6 }}>{s.focus}</span>}
                            {s.why && <div className="muted small">why: {s.why}</div>}
                            {s.how && <div className="muted small">how: {s.how}</div>}
                          </li>
                        ))}
                      </ol>
                      <p className="muted small" style={{ marginTop: 10 }}>
                        from {plan.model}, prompt v{plan.prompt_version} - stored with the scan; nothing here runs by itself.
                      </p>
                    </div>
                  ) : (
                    !planBusy && <p className="muted small" style={{ marginTop: 8 }}>No plan yet for this scan.</p>
                  )}
                </>
              )}
            </div>

            {/* results: findings with/without annotations */}
            {pass !== "plan" && findings.length > 0 && (
              <div className="panel">
                <table>
                  <thead>
                    <tr>
                      <th>Severity</th><th>Verdict</th><th>Title</th>
                      <th title="engine confidence - unchanged by AI">Engine</th>
                      <th title="advisory assessment from the model">AI says</th>
                      <th title="model's suggested priority 1-5">Pri</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findings.map((f) => (
                      <tr key={f.id}>
                        <td><SevChip sev={f.severity} /></td>
                        <td><span className={`badge ${f.verdict}`}>{f.verdict}</span></td>
                        <td style={{ maxWidth: 280, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{f.title}</td>
                        <td className="mono">{Math.round(f.confidence * 100)}%</td>
                        <td>
                          {f.analysis ? (
                            <span
                              className={ASSESS_CHIP[f.analysis.assessment] ?? "chip"}
                              title={`${f.analysis.why}${f.analysis.model ? ` · ${f.analysis.model}${f.analysis.pass === "deep" ? " (deep)" : ""}` : ""}`}
                            >
                              {f.analysis.assessment.replace("_", " ")}
                            </span>
                          ) : (
                            <span className="muted small">-</span>
                          )}
                        </td>
                        <td className="mono">{f.analysis?.priority ?? "-"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </>
  );
}

// small local severity chip (matches the findings table style)
function SevChip({ sev }: { sev: string }) {
  const map: Record<string, string> = { critical: "crit", high: "high", medium: "med", low: "low", info: "info" };
  return <span className={`chip ${map[sev] ?? "info"}`}>{sev.toUpperCase()}</span>;
}

// local toggle switch (same markup as the Settings screen)
function Switch(props: { label: string; desc: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="sw-row">
      <span
        className={`sw ${props.checked ? "on" : ""}`}
        role="switch" aria-checked={props.checked}
        onClick={(e) => { e.preventDefault(); props.onChange(!props.checked); }}
      >
        <i />
      </span>
      <span className="sw-txt">
        <span className="sw-label">{props.label}</span>
        <span className="sw-desc muted small">{props.desc}</span>
      </span>
    </label>
  );
}
