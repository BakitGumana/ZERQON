import { useEffect, useState } from "react";
import { api, type TargetModel } from "../api";
import { Skeleton } from "../components/skeleton";

// Brain screen (Session 6): what the engine LEARNED about the target —
// the playbook derived from the stack, what every parameter actually does
// (semantics), the filter profile the canary discovered (what characters
// survive, what gets stripped or encoded), and the noise profile that
// calibrates every threshold. Split out of the Target screen, which keeps
// the recon results (technology, authentication).
export function BrainScreen(props: { scanId: string | null; target: string; mission?: string }) {
  const [model, setModel] = useState<TargetModel | null>(null);
  const [missing, setMissing] = useState(false);

  useEffect(() => {
    if (!props.scanId) {
      setMissing(true);
      return;
    }
    setMissing(false);
    setModel(null);
    api.profile(props.scanId)
      .then((r) => setModel(r.profile))
      .catch(() => setMissing(true));
  }, [props.scanId]);

  if (!props.scanId) {
    return (
      <>
        <h2 className="sect">Brain</h2>
        <div className="panel soon"><p><b>No scan selected.</b></p>
          <p className="muted">Run a scan — the brain builds the target model between discovery and attack phases.</p></div>
      </>
    );
  }
  if (missing) {
    return (
      <>
        <h2 className="sect">Brain</h2>
        <div className="panel soon"><p><b>No target model for this scan.</b></p>
          <p className="muted">This scan ran before the reasoning layer, or the target was unreachable during profiling.</p></div>
      </>
    );
  }
  if (!model) {
    return <><h2 className="sect">Brain</h2><Skeleton lines={4} /></>;
  }

  const checks = model.checks ?? [];
  const filters = model.filters ?? [];
  const byRole = groupByRole(model.params ?? []);
  const roleOrder = ["object-id", "sort", "redirect", "file", "search", "template", "user-ref", "email", "filter", "paging", "token", "language", "boolean", "numeric", "free-text"];

  return (
    <>
      <h2 className="sect">Brain</h2>
      <p className="muted small" style={{ marginBottom: 16 }}>
        what the engine learned about <span className="mono">{model.target}</span> · {model.noise.samples} profiling requests
      </p>

      {props.mission && (
        <div className="panel" style={{ padding: "12px 16px", marginBottom: 16, borderColor: "rgba(123, 123, 123, 0.4)" }}>
          <div className="row1">
            <span className="chip info mono">mission · {props.mission}</span>
            <span className="muted small">this run's orders — the ladder, budget and module emphasis derive from it</span>
          </div>
        </div>
      )}

      <h2 className="sect">Playbook ({checks.length})</h2>
      {checks.length === 0 ? (
        <p className="muted small">no product-specific playbook for the detected stack.</p>
      ) : (
        <div className="tcards">
          {checks.map((c, i) => (
            <div className="panel tcard" key={i}>
              <div className="kind">playbook · {c.path}</div>
              <div className="tname" style={{ fontSize: 13 }}>{c.title}</div>
              <div className="tevi">{c.why}</div>
            </div>
          ))}
        </div>
      )}

      <h2 className="sect">Parameter semantics ({(model.params ?? []).length})</h2>
      {(model.params ?? []).length === 0 ? (
        <p className="muted small">no parameters discovered by the crawl.</p>
      ) : (
        roleOrder.filter((r) => byRole[r]?.length).map((role) => (
          <div key={role}>
            <p className="msec"><span className={`role-${role}`}>{role}</span> · {byRole[role].length}</p>
            <div className="panel" style={{ marginBottom: 10 }}>
              <table>
                <thead><tr><th>Parameter</th><th>Where</th><th>Shape</th><th>Endpoint</th><th>Why this role</th></tr></thead>
                <tbody>
                  {byRole[role].map((p, i) => (
                    <tr key={i}>
                      <td className="mono">{p.name}</td>
                      <td><span className="chip">{p.in}</span></td>
                      <td className="mono muted">{p.shape}</td>
                      <td className="mono muted small" style={{ maxWidth: 260, wordBreak: "break-all" }}>{p.url}</td>
                      <td className="muted small">{p.why}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ))
      )}

      <h2 className="sect">Filter profiles ({filters.length})</h2>
      {filters.length === 0 ? (
        <p className="muted small">no filter profile observed yet — the injection canary builds this during active probing.</p>
      ) : (
        <div className="panel" style={{ marginBottom: 10 }}>
          <table>
            <thead><tr><th>url | param</th><th>Survives raw</th><th>Stripped</th><th>Encoded</th><th>Notes</th></tr></thead>
            <tbody>
              {filters.map((f, i) => (
                <tr key={i}>
                  <td className="mono small" style={{ maxWidth: 260, wordBreak: "break-all" }}>{f.key}</td>
                  <td className="mono">{f.survived ? <code>{f.survived}</code> : <span className="muted">—</span>}</td>
                  <td className="mono muted">{f.stripped ? <code>{f.stripped}</code> : <span className="muted">—</span>}</td>
                  <td className="mono muted small">
                    {f.encoded && Object.keys(f.encoded).length > 0
                      ? Object.entries(f.encoded).slice(0, 6).map(([c, enc]) => `${JSON.stringify(c)}→${enc}`).join(" · ") + (Object.keys(f.encoded).length > 6 ? " · …" : "")
                      : "—"}
                  </td>
                  <td className="muted small">
                    {f.math_eval ? <span className="chip warn" style={{ marginRight: 6 }}>math eval: {f.math_eval}</span> : null}
                    {(f.notes ?? []).join(" · ") || "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {filters.length === 0 && (
        <p className="muted small" style={{ marginTop: -4 }}>&nbsp;</p>
      )}

      <h2 className="sect">Noise profile</h2>
      <div className="panel noisecard">
        <div className="ngrid">
          <div className="nitem"><div className="nl">timing p50</div><div className="nv">{ms(model.noise.timing_p50)}</div></div>
          <div className="nitem"><div className="nl">timing p95</div><div className="nv">{ms(model.noise.timing_p95)}</div></div>
          <div className="nitem"><div className="nl">jitter</div><div className="nv">{ms(model.noise.timing_jitter)}</div></div>
          <div className="nitem"><div className="nl">body variance</div><div className="nv">{pct(model.noise.body_variance)}</div></div>
          <div className="nitem"><div className="nl">dynamic tokens</div><div className="nv">{model.noise.dynamic_tokens?.length ?? 0}</div></div>
          <div className="nitem"><div className="nl">soft-404</div><div className="nv">{model.noise.soft404_status || "—"} <span className="muted small">sim {model.noise.soft404_sim.toFixed(2)}</span></div></div>
          <div className="nitem"><div className="nl">connection drops</div><div className="nv">{model.noise.connection_drops}</div></div>
        </div>
        {(model.noise.dynamic_tokens?.length ?? 0) > 0 && (
          <p className="muted small mono" style={{ marginTop: 10 }}>
            changing values the diff engine ignores: {model.noise.dynamic_tokens!.slice(0, 6).join(" · ")}
            {model.noise.dynamic_tokens!.length > 6 ? " · …" : ""}
          </p>
        )}
      </div>
    </>
  );
}

function groupByRole(params: NonNullable<TargetModel["params"]>): Record<string, NonNullable<TargetModel["params"]>> {
  const out: Record<string, NonNullable<TargetModel["params"]>> = {};
  for (const p of params) {
    (out[p.role] ??= []).push(p);
  }
  return out;
}

function ms(seconds: number): string {
  return seconds >= 1 ? `${seconds.toFixed(2)}s` : `${Math.round(seconds * 1000)}ms`;
}
function pct(v: number): string {
  return `${(v * 100).toFixed(1)}%`;
}
