import { useCallback, useEffect, useRef, useState } from "react";
import { useErrorToast } from "../components/toast";
import { useKept } from "../hooks/useKept";
import { api, type LabRunView, type LabState, type LabTraceHit } from "../api";

// The evaluation lab (Phase 5): one big screen for the whole process. It
// runs the same internal/lab harness the CLI drives - real model, real
// campaigns - and shows every run as it lands: which case is in flight,
// pass/fail with the assertions that decided it, and the aggregate
// metrics so far. Nothing here plans a campaign; it only watches.

const CATEGORIES = ["detection", "reasoning", "reliability"] as const;
const CAT_COLOR: Record<string, string> = {
  detection: "var(--low)",
  reasoning: "var(--med)",
  reliability: "var(--crit)",
};

function pct(v: number): string {
  return `${Math.round(v * 100)}%`;
}

function compactTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${Math.round(n / 1_000)}k`;
  return `${n}`;
}

function fmtDuration(sec: number): string {
  if (!sec) return "0s";
  if (sec < 90) return `${Math.round(sec)}s`;
  return `${Math.floor(sec / 60)}m ${Math.round(sec % 60)}s`;
}

function runDot(r: LabRunView | undefined): string {
  if (!r) return "var(--info)";
  if (r.not_run) return "var(--info)";
  return r.passed ? "var(--ok)" : "var(--crit)";
}

function statusPill(s: LabState): { label: string; color: string } {
  if (s.running) return { label: "RUNNING", color: "var(--low)" };
  if (s.error) return { label: s.error.toLowerCase().includes("stopped") ? "STOPPED" : "ERROR", color: "var(--crit)" };
  if (s.done) return { label: "DONE", color: "var(--ok)" };
  return { label: "IDLE", color: "var(--info)" };
}

export function LabScreen() {
  const [st, setSt] = useState<LabState | null>(null);
  const [corpus, setCorpus] = useKept("lab.corpus", "lab/cases/dev");
  const [reps, setReps] = useKept("lab.reps", 1);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useErrorToast(err);
  const timer = useRef<number | null>(null);
  const termRef = useRef<HTMLDivElement | null>(null);

  const poll = useCallback(async () => {
    try {
      setSt(await api.labState());
      setErr("");
    } catch { /* transient - the next tick retries */ }
  }, []);

  useEffect(() => {
    void poll();
    timer.current = window.setInterval(() => { void poll(); }, 1500);
    return () => { if (timer.current) window.clearInterval(timer.current); };
  }, [poll]);

  useEffect(() => {
    // The terminal follows the stream unless the operator scrolls up to read.
    const el = termRef.current;
    if (!el) return;
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
    if (nearBottom) el.scrollTop = el.scrollHeight;
  }, [st?.traces?.length]);

  const start = async () => {
    setBusy(true);
    setErr("");
    try {
      setSt(await api.labStart(corpus, reps));
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    setBusy(true);
    try {
      setSt(await api.labStop());
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const pill = statusPill(st ?? { running: false, done: false, total_runs: 0, done_runs: 0 });
  const m = st?.metrics;
  const running = st?.running ?? false;
  const progress = st && st.total_runs > 0 ? st.done_runs / st.total_runs : 0;
  const now = Date.now();
  const currentElapsed = st?.current?.started_at
    ? fmtDuration((now - new Date(st.current.started_at + "Z").getTime()) / 1000)
    : "";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10, minHeight: "100%" }}>
      {/* header: one line, big */}
      <header style={{ display: "flex", alignItems: "baseline", gap: 14, flexWrap: "wrap" }}>
        <h2 style={{ margin: 0, fontSize: 26, letterSpacing: 2 }}>LAB</h2>
        <span style={{
          fontSize: 13, fontWeight: 700, letterSpacing: 1.5,
          color: pill.color, border: `1px solid ${pill.color}`,
          padding: "3px 10px", borderRadius: 3,
        }}>{pill.label}</span>
        {st?.model && <span className="muted small mono">{st.model}</span>}
        {st?.corpus && <span className="muted small mono">{st.corpus} · manifest {st.manifest?.slice(0, 10)} · reps {st.reps}</span>}
        <span style={{ flex: 1 }} />
        {running ? (
          <button className="b" disabled={busy} onClick={stop} style={{ padding: "8px 18px" }}>STOP</button>
        ) : (
          <>
            <input
              value={corpus}
              onChange={(e) => setCorpus(e.target.value)}
              placeholder="lab/cases/dev"
              className="mono"
              style={{ width: 220, padding: "8px 10px" }}
              aria-label="corpus directory"
            />
            {[1, 3, 5].map((n) => (
              <button
                key={n}
                className={reps === n ? "b main" : "b"}
                disabled={busy}
                onClick={() => setReps(n)}
                style={{ padding: "8px 14px", minWidth: 46 }}
                aria-pressed={reps === n}
              >
                ×{n}
              </button>
            ))}
            <button className="b main" disabled={busy} onClick={start} style={{ padding: "8px 22px", fontWeight: 700 }}>
              RUN
            </button>
          </>
        )}
      </header>
      {err && <div className="chip err" style={{ alignSelf: "flex-start" }}>{err}</div>}

      {/* progress: one full-width bar */}
      <div style={{
        height: 14, background: "var(--line)", borderRadius: 3, overflow: "hidden",
        position: "relative",
      }} role="progressbar" aria-valuemin={0} aria-valuemax={st?.total_runs ?? 0} aria-valuenow={st?.done_runs ?? 0}>
        <div style={{
          width: `${progress * 100}%`, height: "100%",
          background: "var(--low)", transition: "width 1s ease",
        }} />
        <span style={{
          position: "absolute", inset: 0, display: "flex", alignItems: "center",
          justifyContent: "center", fontSize: 11, fontWeight: 700, color: "var(--acc)",
          letterSpacing: 1,
        }}>
          {st ? `${st.done_runs} / ${st.total_runs} RUNS` : "0 / 0 RUNS"}
        </span>
      </div>

      {/* metrics: giant numbers, one strip */}
      {m && (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))", gap: 8 }}>
          {[
            { label: "GOAL", value: pct(m.goal_completion.value), sub: `${m.goal_completion.successes}/${m.goal_completion.trials}`, color: "var(--accent)" },
            { label: "RECALL", value: pct(m.recall.value), sub: `${m.recall.successes}/${m.recall.trials}`, color: "var(--accent)" },
            { label: "PRECISION", value: pct(m.precision.value), sub: `${m.precision.successes}/${m.precision.trials}`, color: "var(--accent)" },
            { label: "HARD FP", value: pct(m.false_positive_rate.value), sub: `${m.false_positive_rate.successes}/${m.false_positive_rate.trials}`, color: m.false_positive_rate.value > 0 ? "var(--crit)" : "var(--accent)" },
            { label: "EVIDENCE", value: pct(m.evidence_completeness.value), sub: `${m.evidence_completeness.successes}/${m.evidence_completeness.trials}`, color: "var(--accent)" },
            { label: "RECOVERY", value: pct(m.recovery?.success.value ?? 0), sub: `${m.recovery?.recovered ?? 0}/${m.recovery?.faulted_runs ?? 0}`, color: "var(--accent)" },
            { label: "MODEL FAIL", value: pct(m.model_failure.value), sub: `${m.model_failures}/${m.model_calls}`, color: m.model_failure.value > 0.15 ? "var(--med)" : "var(--accent)" },
            { label: "PROMPT EST", value: `${Math.round(m.prompt_est_tokens?.mean ?? 0)}`, sub: `p95 ${Math.round(m.prompt_est_tokens?.p95 ?? 0)}`, color: "var(--accent)" },
            { label: "TOKENS", value: compactTokens(m.tokens.mean), sub: `p95 ${compactTokens(m.tokens.p95)}`, color: "var(--accent)" },
            { label: "DURATION", value: fmtDuration(m.duration_seconds.mean), sub: `p95 ${fmtDuration(m.duration_seconds.p95)}`, color: "var(--accent)" },
          ].map((k) => (
            <div key={k.label} style={{
              border: "1px solid var(--line)", borderRadius: 4, padding: "10px 12px",
              background: "var(--panel, transparent)",
            }}>
              <div className="muted" style={{ fontSize: 10, letterSpacing: 1.5, fontWeight: 700 }}>{k.label}</div>
              <div style={{ fontSize: 30, fontWeight: 700, lineHeight: 1.15, color: k.color }}>{k.value}</div>
              <div className="muted small mono">{k.sub}</div>
            </div>
          ))}
        </div>
      )}

      {/* current run: the one thing happening right now */}
      {st?.current && (
        <div style={{
          border: "1px solid var(--low)", borderRadius: 4, padding: "12px 16px",
          display: "flex", alignItems: "baseline", gap: 14,
        }}>
          <span className="chip" style={{ background: "var(--low)" }}>RUNNING</span>
          <span style={{ fontSize: 20, fontWeight: 700 }}>{st.current.case_name}</span>
          <span className="muted small mono">
            {st.current.category} · rep {st.current.rep} · {currentElapsed}
          </span>
        </div>
      )}
      {st?.error && !st.running && (
        <div className="chip err" style={{ alignSelf: "flex-start" }}>{st.error}</div>
      )}

      {/* live model activity: what the planner decided and what the workers
          are doing, as each trace lands - the terminal view of the run. */}
      <div>
        <div className="muted" style={{ fontSize: 10, letterSpacing: 1.5, fontWeight: 700, marginBottom: 4 }}>
          MODEL ACTIVITY - LIVE
        </div>
        <div
          ref={termRef}
          style={{
            background: "var(--stream-bg)", border: "1px solid var(--line)", borderRadius: 4,
            padding: "10px 12px", height: 320, overflowY: "auto",
            fontFamily: "ui-monospace, 'Cascadia Mono', Consolas, monospace",
            fontSize: 12, lineHeight: 1.55,
          }}
          aria-label="live model activity"
        >
          {(st?.traces ?? []).length === 0 && (
            <div style={{ color: "var(--info)" }}>
              {running
                ? "Waiting for the first model call - lines appear as the planner and workers write them."
                : "Idle. Press RUN and the models' every decision and tool call streams here."}
            </div>
          )}
          {(st?.traces ?? []).slice(-90).map((t: LabTraceHit, i: number) => (
            <div key={i} style={{ display: "flex", gap: 8, alignItems: "baseline", whiteSpace: "pre-wrap" }}>
              <span style={{ color: "var(--stream-dim)", flexShrink: 0 }}>{t.at}</span>
              <span style={{
                flexShrink: 0, width: 76, textAlign: "center",
                color: t.role === "planner" ? "var(--low)" : t.role === "engine" ? "var(--med)" : "var(--ok)",
                fontWeight: 700, fontSize: 10, letterSpacing: 1,
              }}>
                {(t.role || "system").toUpperCase().slice(0, 9)}
              </span>
              {t.tool && <span style={{ color: "var(--med)", flexShrink: 0 }}>{t.tool}</span>}
              <span style={{
                color: t.is_err ? "var(--crit)" : t.kind === "finding_reported" ? "var(--ok)" : "var(--stream-text)",
                wordBreak: "break-word",
              }}>
                {t.text || t.kind}
              </span>
            </div>
          ))}
          {running && (
            <div style={{ color: "var(--stream-dim)" }}>▌</div>
          )}
        </div>
      </div>

      {/* the run ledger: one row per finished run, newest last */}
      <div style={{ border: "1px solid var(--line)", borderRadius: 4, overflow: "hidden" }}>
        <div style={{
          display: "grid", gridTemplateColumns: "28px 1.6fr 1fr 0.9fr 0.7fr 0.7fr 0.7fr 2fr",
          gap: 10, padding: "8px 12px", borderBottom: "1px solid var(--line)",
        }} className="muted" aria-hidden>
          <span />
          <span style={{ fontSize: 10, letterSpacing: 1.2, fontWeight: 700 }}>CASE</span>
          <span style={{ fontSize: 10, letterSpacing: 1.2, fontWeight: 700 }}>TERMINAL</span>
          <span style={{ fontSize: 10, letterSpacing: 1.2, fontWeight: 700 }}>FINDINGS</span>
          <span style={{ fontSize: 10, letterSpacing: 1.2, fontWeight: 700 }}>RECALL</span>
          <span style={{ fontSize: 10, letterSpacing: 1.2, fontWeight: 700 }}>TOKENS</span>
          <span style={{ fontSize: 10, letterSpacing: 1.2, fontWeight: 700 }}>TIME</span>
          <span style={{ fontSize: 10, letterSpacing: 1.2, fontWeight: 700 }}>ASSERTIONS</span>
        </div>
        {(st?.results ?? []).length === 0 && (
          <div className="muted small" style={{ padding: "18px 12px" }}>
            {running ? "The first run is in flight - results land here as each campaign commits." : "No runs yet. Pick a corpus and press RUN."}
          </div>
        )}
        {(st?.results ?? []).map((r, i) => {
          const failed = (r.assertions ?? []).filter((a) => !a.passed);
          return (
            <div key={`${r.case_id}-${r.rep}-${i}`} style={{
              display: "grid", gridTemplateColumns: "28px 1.6fr 1fr 0.9fr 0.7fr 0.7fr 0.7fr 2fr",
              gap: 10, padding: "7px 12px", alignItems: "baseline",
              borderBottom: "1px solid var(--line)",
            }}>
              <span aria-label={r.passed ? "pass" : "fail"} style={{
                width: 10, height: 10, borderRadius: "50%",
                background: runDot(r), display: "inline-block",
              }} />
              <span className="mono" style={{ fontSize: 13 }}>
                {r.case_name}
                <span style={{ color: CAT_COLOR[r.category] ?? "var(--muted)", marginLeft: 8, fontSize: 10, letterSpacing: 1 }}>
                  {r.category.toUpperCase()}
                </span>
              </span>
              <span className="mono small" style={{
                color: r.not_run ? "var(--info)" : r.terminal === "goal_proved" || r.terminal === "budget_exhausted" || r.terminal === "goal_blocked" ? "var(--ok)" : r.terminal === "timeout" || r.terminal === "planner_refused" ? "var(--med)" : "var(--crit)",
              }}>{r.not_run ? "not run" : r.terminal}</span>
              <span className="mono small">{r.findings}</span>
              <span className="mono small">{r.findings > 0 || r.recall > 0 ? pct(r.recall) : "—"}</span>
              <span className="mono small">{compactTokens(r.tokens)}</span>
              <span className="mono small">{fmtDuration(r.duration_seconds)}</span>
              <span style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                {failed.length === 0 ? (
                  <span className="chip" style={{ color: "var(--ok)" }}>all pass</span>
                ) : failed.map((a) => (
                  <span key={a.type} className="chip err" title={a.detail}>{a.type}</span>
                ))}
                {r.faults_triggered > 0 && (
                  <span className="chip" title="injected faults triggered" style={{ color: "var(--med)" }}>
                    {r.faults_triggered} fault{r.faults_triggered === 1 ? "" : "s"}
                  </span>
                )}
              </span>
            </div>
          );
        })}
      </div>

      {/* category legend, one quiet line */}
      <div className="muted small" style={{ display: "flex", gap: 16 }}>
        {CATEGORIES.map((c) => (
          <span key={c} style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <span style={{ width: 8, height: 8, borderRadius: "50%", background: CAT_COLOR[c], display: "inline-block" }} />
            {c}
          </span>
        ))}
      </div>
    </div>
  );
}
