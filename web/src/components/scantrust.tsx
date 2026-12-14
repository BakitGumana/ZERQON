import { api, type Scan } from "../api";

// ScanTrust (v4 H, plan V4-28): renders the scan metadata the engine
// persists for trust and transparency - the stage waterfall (why
// candidates were declined), crawl reachability (discovered vs exercised
// parameters), and the agent run's seed/model provenance. One component,
// fed by getScan's metadata map.

type Kills = Record<string, number>;

type Reachability = {
  discovered?: number;
  exercised?: number;
  unprobed?: string[];
};

const KILL_LABELS: Array<[string, string]> = [
  ["soft-404", "soft-404 (payload ≈ baseline)"],
  ["waf-blocked", "WAF blocked"],
  ["triage", "triage memory"],
  ["repro-unstable", "unstable server (re-send mismatch)"],
  ["threshold", "below confidence threshold"],
  ["deduped", "duplicate (merged)"],
  ["refetch-failed", "baseline re-fetch failed"],
];

function parseJSON<T>(raw?: string): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export async function fetchScanTrust(scanID: string): Promise<Scan | null> {
  const d = await api.getScan(scanID);
  return d.scan ?? null;
}

export function ScanTrust(props: { scan: Scan }) {
  const meta = props.scan.metadata ?? {};

  const kills = parseJSON<Kills>(meta["stage_waterfall"]);
  const reach = parseJSON<Reachability>(meta["reachability"]);
  const seed = meta["ai_agent_seed"];
  const model = meta["ai_agent_model"];
  const promptVersion = meta["ai_agent_prompt_version"];
  const injectionDetected = meta["ai_agent_injection_detected"];

  const totalKills = kills ? Object.values(kills).reduce((a, b) => a + b, 0) : 0;
  const hasAnything = totalKills > 0 || reach != null || seed != null;

  if (!hasAnything) return null;

  return (
    <details className="panel" style={{ marginBottom: 12, padding: "10px 14px" }}>
      <summary className="muted small" style={{ cursor: "pointer" }}>
        Trust &amp; transparency (v4) - stage waterfall, crawl reachability, agent provenance
      </summary>

      {reach != null && typeof reach.discovered === "number" && (
        <div style={{ marginTop: 8 }}>
          <b className="small">Crawl reachability</b>
          <div className="muted small" style={{ marginTop: 2 }}>
            {reach.exercised ?? 0} of {reach.discovered} discovered parameter(s) exercised by probes
            {reach.exercised === 0 && reach.discovered > 0 && (
              <span style={{ color: "var(--crit)" }}>
                {" "}- NO parameters probed: param-driven findings are NOT expected this scan
              </span>
            )}
            {(reach.unprobed?.length ?? 0) > 0 && (
              <div className="mono small" style={{ marginTop: 4, color: "var(--muted)" }}>
                unprobed: {reach.unprobed!.slice(0, 6).join(" · ")}
                {reach.unprobed!.length > 6 ? ` · … (+${reach.unprobed!.length - 6})` : ""}
              </div>
            )}
          </div>
        </div>
      )}

      {kills != null && totalKills > 0 && (
        <div style={{ marginTop: 10 }}>
          <b className="small">Stage waterfall</b>
          <span className="muted small"> - {totalKills} candidate(s) declined, with reasons:</span>
          <div className="mono small" style={{ marginTop: 4 }}>
            {KILL_LABELS.map(([key, label]) =>
              kills[key] ? (
                <div key={key} className="muted" style={{ display: "flex", justifyContent: "space-between", maxWidth: 420 }}>
                  <span>{label}</span>
                  <span>{kills[key]}</span>
                </div>
              ) : null,
            )}
          </div>
        </div>
      )}

      {seed && (
        <div style={{ marginTop: 10 }}>
          <b className="small">Agent run provenance</b>
          <div className="mono small muted" style={{ marginTop: 2 }}>
            model {model ?? "?"} · prompt v{promptVersion ?? "?"} · seed {seed}
          </div>
          {injectionDetected && (
            <div className="small" style={{ color: "var(--crit)", marginTop: 2 }}>
              prompt-injection canary echoed at step {injectionDetected} - affected proposal dropped
            </div>
          )}
        </div>
      )}
    </details>
  );
}
