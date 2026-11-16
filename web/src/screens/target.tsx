import { useEffect, useState } from "react";
import { api, type TargetModel } from "../api";
import { Skeleton } from "../components/skeleton";

// Target screen: the brain's mental map of the target — tech stack with
// detection evidence, auth model, parameter semantics with the WHY of each
// classification, and the noise profile that calibrates the pipeline.
export function TargetScreen(props: { scanId: string | null; target: string }) {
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
        <h2 className="sect">Target</h2>
        <div className="panel soon"><p><b>No scan selected.</b></p>
          <p className="muted">Run a scan — the brain builds the target model between discovery and attack phases.</p></div>
      </>
    );
  }
  if (missing) {
    return (
      <>
        <h2 className="sect">Target</h2>
        <div className="panel soon"><p><b>No target model for this scan.</b></p>
          <p className="muted">This scan ran before the reasoning layer, or the target was unreachable during profiling.</p></div>
      </>
    );
  }
  if (!model) {
    return <><h2 className="sect">Target</h2><Skeleton lines={4} /></>;
  }

  const tech = model.tech ?? [];
  const checks = model.checks ?? [];
  const byRole = groupByRole(model.params ?? []);
  const roleOrder = ["object-id", "sort", "redirect", "file", "search", "template", "user-ref", "email", "filter", "paging", "token", "language", "boolean", "numeric", "free-text"];

  return (
    <>
      <h2 className="sect">Target model</h2>
      <p className="muted small" style={{ marginBottom: 16 }}>
        built by the reasoning layer for <span className="mono">{model.target}</span> · {model.noise.samples} profiling requests
      </p>

      <h2 className="sect">Technology</h2>
      {tech.length === 0 ? (
        <p className="muted small">nothing fingerprinted yet.</p>
      ) : (
        <div className="tcards">
          {tech.map((t, i) => (
            <div className="panel tcard" key={i}>
              <div className="kind">{t.kind}</div>
              <div className="tname">{t.name}</div>
              {t.version && <div className="tver">{t.version}</div>}
              <div className="tevi">{t.evidence}</div>
            </div>
          ))}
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

      <h2 className="sect">Authentication</h2>
      <div className="panel authcard">
        <div className="arow"><b>Login page</b><span>{model.auth.has_login ? <span className="mono">{model.auth.login_url ?? "seen in crawl"}</span> : "not observed"}</span></div>
        <div className="arow"><b>Credentials tested</b><span>{model.auth.auth_tested ? <span className={model.auth.logged_in ? "chip ok" : "chip err"}>{model.auth.logged_in ? "logged in" : "not authenticated"}</span> : <span className="chip">no credentials configured</span>}</span></div>
        <div className="arow"><b>Session cookies</b><span className="mono">{model.auth.cookie_names?.length ? model.auth.cookie_names.join(", ") : "—"}</span></div>
        {model.auth.notes && <div className="arow"><b>Notes</b><span className="muted">{model.auth.notes}</span></div>}
      </div>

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
