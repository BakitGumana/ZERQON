import { useEffect, useState } from "react";
import { api, type TargetModel } from "../api";
import { Skeleton } from "../components/skeleton";

export function IntelScreen(props: { scanId: string | null }) {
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
        <h2 className="sect">Intel</h2>
        <div className="panel soon"><p><b>No scan selected.</b></p>
          <p className="muted">Pick a scan in History — its extracted JS intelligence is stored with the target model.</p></div>
      </>
    );
  }
  if (missing) {
    return (
      <>
        <h2 className="sect">Intel</h2>
        <div className="panel soon"><p><b>No target model for this scan.</b></p>
          <p className="muted">This scan ran before the reasoning layer, or the target was unreachable.</p></div>
      </>
    );
  }
  if (!model) {
    return <><h2 className="sect">Intel</h2><Skeleton lines={5} /></>;
  }

  const intel = model.intel ?? [];
  const byKind = (kind: string) => intel.filter((e) => e.kind === kind);

  const groups: Array<{ kind: string; title: string; icon: string; blurb: string }> = [
    { kind: "endpoint", title: "Endpoints from JS", icon: "📡", blurb: "routes that exist in code but are never linked in the HTML" },
    { kind: "param", title: "Hidden parameters", icon: "🔑", blurb: "parameters read client-side — attack surface the crawler cannot see" },
    { kind: "sink", title: "DOM sinks", icon: "⚠", blurb: "locations where tainted input would execute (innerHTML, eval…)" },
    { kind: "secret", title: "Config & secrets", icon: "🗝", blurb: "keys, tokens and internal config baked into bundles" },
    { kind: "sourcemap", title: "Source maps", icon: "🗺", blurb: "source maps publishing the original code" },
  ];

  return (
    <>
      <h2 className="sect">JS intelligence</h2>
      <p className="muted small" style={{ marginBottom: 16 }}>
        {intel.length} entries extracted from {new Set(intel.map((e) => e.file)).size} JavaScript file(s)
        for <span className="mono">{model.target}</span> — every entry feeds specific attack modules.
      </p>

      {intel.length === 0 && (
        <div className="panel soon"><p><b>Nothing extracted.</b></p>
          <p className="muted">The crawl found no JavaScript files, or the bundles contained no extractable intelligence.</p></div>
      )}

      {groups.map((g) => {
        const entries = byKind(g.kind);
        if (entries.length === 0) return null;
        return (
          <div key={g.kind}>
            <p className="msec">{g.icon} {g.title} · {entries.length} <span className="muted">— {g.blurb}</span></p>
            <div className="panel" style={{ marginBottom: 12 }}>
              {entries.map((e, i) => (
                <div key={i} className="intel-row">
                  <div className="intel-main">
                    <span className="mono intel-value">{e.value}</span>
                    {e.file && <span className="mono small muted"> ← {e.file}</span>}
                  </div>
                  {e.context && <div className="mono small muted intel-ctx">{e.context}</div>}
                  {(e.feeds?.length ?? 0) > 0 && (
                    <div className="intel-feeds">
                      {e.feeds!.map((f) => <span key={f} className="chip info">{f}</span>)}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        );
      })}
    </>
  );
}
