import { useEffect, useState } from "react";
import { api, type TargetModel } from "../api";
import { Skeleton } from "../components/skeleton";

// Target screen (Session 6): the RECON half of the target model -
// technology stack with detection evidence and the authentication
// picture. Parameter semantics, playbook, filter profiles and noise
// live on the Brain screen; extracted loot (endpoints, secrets…) on
// the Extracted screen.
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

  const head = <header className="page-head"><div><h2>Target</h2></div></header>;

  if (!props.scanId) {
    return (
      <>
        {head}
        <div className="panel soon"><p><b>No scan selected.</b></p>
          <p className="muted">Run a scan - the brain builds the target model between discovery and attack phases.</p></div>
      </>
    );
  }
  if (missing) {
    return (
      <>
        {head}
        <div className="panel soon"><p><b>No target model for this scan.</b></p>
          <p className="muted">This scan ran before the reasoning layer, or the target was unreachable during profiling.</p></div>
      </>
    );
  }
  if (!model) {
    return <>{head}<Skeleton lines={4} /></>;
  }

  const tech = model.tech ?? [];

  return (
    <>
      <header className="page-head">
        <div>
          <h2>Target</h2>
          <p className="muted small">
            recon picture for <span className="mono">{model.target}</span> · what the stack and the auth flow look like from outside
          </p>
        </div>
      </header>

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

      <h2 className="sect">Authentication</h2>
      <div className="panel authcard">
        <div className="arow"><b>Login page</b><span>{model.auth.has_login ? <span className="mono">{model.auth.login_url ?? "seen in crawl"}</span> : "not observed"}</span></div>
        <div className="arow"><b>Credentials tested</b><span>{model.auth.auth_tested ? <span className={model.auth.logged_in ? "chip ok" : "chip err"}>{model.auth.logged_in ? "logged in" : "not authenticated"}</span> : <span className="chip">no credentials configured</span>}</span></div>
        <div className="arow"><b>Session cookies</b><span className="mono">{model.auth.cookie_names?.length ? model.auth.cookie_names.join(", ") : "-"}</span></div>
        {model.auth.notes && <div className="arow"><b>Notes</b><span className="muted">{model.auth.notes}</span></div>}
      </div>

      <p className="muted small" style={{ marginTop: 18 }}>
        What the engine <i>learned</i> from this - parameter semantics, filter profiles, playbook, noise - is on the <b>Brain</b> screen.
      </p>
    </>
  );
}
