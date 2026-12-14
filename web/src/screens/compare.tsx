import { useEffect, useState } from "react";
import { authedURL, type Scan } from "../api";
import { Select } from "../components/select";
import { Skeleton } from "../components/skeleton";

type Delta = { title: string; severity: string; verdict: string; confidence: number; asset?: string; module?: string };
type CompareData = {
  base: string;
  against: string;
  new: Delta[];
  resolved: Delta[];
  changed: Delta[];
  counts?: { new: number; resolved: number; changed: number };
  summary: string;
};

const SEV_CHIP: Record<string, string> = {
  critical: "crit", high: "high", medium: "med", low: "low", info: "info",
};

const VERDICT_HELP: Record<string, string> = {
  vulnerable: "verified: the evidence reproduced and the confidence cleared the vulnerable bar",
  suspected: "strong signal, but manual confirmation is advised before acting",
  filtered: "a WAF or filter interacted with the probe - the response is not evidence of absence",
  inconclusive: "the server's behavior was too unstable or the evidence did not reproduce",
};

// Compare screen: the continuous-monitoring view. Re-scan a target and
// read the delta - new, resolved and changed findings between two scans.
// Without a picked baseline the server resolves the workspace rerun's
// recorded compare_to automatically (Session 5 polish).
export function CompareScreen(props: { scans: Scan[]; baseId: string | null; onOpenScan: (id: string) => void }) {
  const [baseId, setBaseId] = useState(props.baseId ?? props.scans[0]?.id ?? "");
  const [againstId, setAgainstId] = useState(props.scans[1]?.id ?? "");
  const [data, setData] = useState<CompareData | null>(null);
  const [err, setErr] = useState("");

  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    if (!baseId || baseId === againstId) {
      setData(null);
      return;
    }
    setData(null);
    setErr("");
    // empty against = let the server use the scan's recorded rerun baseline
    fetch(authedURL(`/api/scans/${baseId}/compare${againstId ? `?against=${encodeURIComponent(againstId)}` : ""}`))
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`api ${r.status}`))))
      .then((d: CompareData) => setData(d))
      .catch((e) => {
        // keep the status, not the raw message: 400 means "no baseline yet",
        // which is a state to explain, not an error to dump on the operator
        const m = String(e.message || e).match(/api (\d+)/);
        setErr(m ? m[1] : String(e.message || e));
      });
  }, [baseId, againstId, reloadKey]);

  const counts = data?.counts ?? {
    new: data?.new.length ?? 0,
    resolved: data?.resolved.length ?? 0,
    changed: data?.changed.length ?? 0,
  };

  if (props.scans.length < 1) {
    return (
      <>
        <header className="page-head">
          <div>
            <h2>Compare scans</h2>
            <p className="muted small">Run a target twice to read what is new, resolved and changed between scans.</p>
          </div>
        </header>
        <div className="panel soon"><p><b>Need two scans of the same target.</b></p>
          <p className="muted">Run a target twice - the compare view reads the delta: what's new, what's resolved, what changed. A workspace rerun (monitoring) records its baseline automatically.</p></div>
      </>
    );
  }

  return (
    <>
      <header className="page-head">
        <div>
          <h2>Compare scans</h2>
          <p className="muted small">
            The continuous-monitoring view: re-scan a target and read the delta. Leave the baseline
            empty to use the scan's recorded monitoring baseline automatically.
          </p>
        </div>
      </header>
      <div className="panel rfilter">
        <Select value={baseId} onChange={setBaseId}
          options={props.scans.map((s) => ({ value: s.id, label: `${s.target} · ${new Date(s.started_at || "").toLocaleDateString()} (${s.status})` }))} />
        <span className="muted">vs</span>
        <Select value={againstId} onChange={setAgainstId}
          options={[{ value: "", label: "auto (recorded monitoring baseline)" }, ...props.scans.filter((s) => s.id !== baseId).map((s) => ({ value: s.id, label: `${s.target} · ${new Date(s.started_at || "").toLocaleDateString()} (${s.status})` }))]} />
        {data && baseId && (
          <a className="btn-secondary" href={authedURL(`/api/scans/${baseId}/compare?${againstId ? `against=${encodeURIComponent(againstId)}&` : ""}format=md`)} download
            title="export the delta as a markdown changelog">Export delta .md</a>
        )}
      </div>

      {err === "400" ? (
        <div className="panel soon">
          <p><b>No baseline for this scan yet.</b></p>
          <p className="muted">
            A comparison needs a second run of the same target. Re-run it from the Dashboard
            ("Re-run workspace") or queue it again, then the delta - new, resolved, changed - lands here.
          </p>
        </div>
      ) : err ? (
        <div className="panel err">
          couldn't load the comparison ({err}) -{" "}
          <button className="btn-curl" style={{ padding: "2px 8px", fontSize: 11 }} onClick={() => setReloadKey((k) => k + 1)}>retry</button>
        </div>
      ) : null}
      {!data && !err && baseId && <Skeleton lines={5} />}
      {data && (
        <>
          <div className="stats" style={{ marginBottom: 14 }}>
            <div className="panel stat">
              <div className="label">New</div>
              <div className={`num ${counts.new > 0 ? "sev-critical" : ""}`}>{counts.new}</div>
            </div>
            <div className="panel stat">
              <div className="label">Resolved</div>
              <div className="num sev-low">{counts.resolved}</div>
            </div>
            <div className="panel stat">
              <div className="label">Changed</div>
              <div className="num sev-medium">{counts.changed}</div>
            </div>
          </div>
          <DeltaGroup title="NEW findings (were not in the earlier scan)" items={data.new} tone="crit" />
          <DeltaGroup title="RESOLVED (present earlier, gone now)" items={data.resolved} tone="ok" />
          <DeltaGroup title="CHANGED (severity/verdict/confidence moved)" items={data.changed} tone="warn" />
        </>
      )}
    </>
  );
}

function DeltaGroup(props: { title: string; items: Delta[]; tone: string }) {
  if (props.items.length === 0) {
    return <p className="muted small">{props.title.split(" ")[0]}: none ✓</p>;
  }
  const border = props.tone === "crit" ? "var(--crit)" : props.tone === "ok" ? "var(--ok)" : "var(--med)";
  return (
    <>
      <p className="msec" style={{ color: border }}>{props.title} · {props.items.length}</p>
      <div className="panel" style={{ marginBottom: 12 }}>
        {props.items.map((d, i) => (
          <div key={i} className="intel-row">
            <div className="intel-main">
              <span className={`chip ${SEV_CHIP[d.severity] ?? "info"}`}>{d.severity}</span>
              <span className={`badge ${d.verdict}`} title={VERDICT_HELP[d.verdict] ?? d.verdict}>{d.verdict}</span>
              <span className="mono small muted">{Math.round(d.confidence * 100)}%</span>
              <span className="intel-value">{d.title}</span>
            </div>
            <div className="mono small muted" style={{ marginTop: 3 }}>
              {d.asset}{d.module ? ` · ${d.module}` : ""}
            </div>
          </div>
        ))}
      </div>
    </>
  );
}
