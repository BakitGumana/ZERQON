import { useCallback, useEffect, useState } from "react";
import { api, type LLMHealth, type LLMProfile, type LLMUsageRow } from "../api";

// LLM profiles (gap-closure G2.1): the provider chain the v2 engine calls.
// The starred card is active; priority orders the failover chain; keys are
// sealed server-side and shown only as hints. v1's advisory single-config
// stays in Settings - this is the engine's registry.

const FORMATS: Array<{ f: LLMProfile["format"]; label: string; hosted: boolean }> = [
  { f: "anthropic", label: "anthropic", hosted: true },
  { f: "openai", label: "openai", hosted: true },
  { f: "openai-responses", label: "openai-responses", hosted: true },
  { f: "ollama", label: "ollama (keyless)", hosted: false },
];

type Draft = {
  id?: string;
  name: string;
  format: LLMProfile["format"];
  base_url: string;
  model: string;
  api_key: string;
  priority: number;
  rate_rpm: number;
};

const emptyDraft: Draft = { name: "", format: "anthropic", base_url: "", model: "", api_key: "", priority: 1, rate_rpm: 0 };

export function LLMScreen() {
  const [profiles, setProfiles] = useState<LLMProfile[] | null>(null);
  const [health, setHealth] = useState<LLMHealth[]>([]);
  const [usage, setUsage] = useState<LLMUsageRow[] | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [error, setError] = useState("");
  const [draft, setDraft] = useState<Draft | null>(null);
  const [probing, setProbing] = useState(false);
  // Tags Ollama reports (GET /api/llm/models); [] when the endpoint is down.
  const [models, setModels] = useState<string[]>([]);

  useEffect(() => {
    let alive = true;
    api.llmModels()
      .then((r) => { if (alive) setModels(r.models ?? []); })
      .catch(() => { /* endpoint offline: free-text model still works */ });
    return () => { alive = false; };
  }, []);

  const load = useCallback(async () => {
    try {
      const [ps, us] = await Promise.all([api.llmProfiles(), api.llmUsage(30)]);
      setProfiles(ps);
      setUsage(us);
    } catch (e) {
      if (String(e).includes("503")) setUnavailable(true);
      else setError(String(e));
    }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const probe = async () => {
    setProbing(true);
    try {
      setHealth(await api.llmHealth());
    } catch (e) {
      setError(String(e));
    } finally {
      setProbing(false);
    }
  };

  const save = async () => {
    if (!draft) return;
    setError("");
    const base = { name: draft.name.trim(), format: draft.format, base_url: draft.base_url.trim(), model: draft.model.trim(), priority: draft.priority, rate_rpm: draft.rate_rpm };
    try {
      if (draft.id) {
        await api.updateLLMProfile(draft.id, { ...base, api_key: draft.api_key || undefined });
      } else {
        await api.createLLMProfile({ ...base, api_key: draft.api_key || undefined });
      }
      setDraft(null);
      await load();
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    }
  };

  const activate = async (id: string) => {
    try {
      await api.activateLLMProfile(id);
      await load();
    } catch (e) {
      setError(String(e));
    }
  };

  const remove = async (id: string) => {
    try {
      await api.deleteLLMProfile(id);
      await load();
    } catch (e) {
      setError(String(e));
    }
  };

  // One click from an installed tag to a prefilled ollama profile for the
  // model installed on the operator's own endpoint.
  const startFrom = (tag: string) => {
    const base = tag.includes("/") ? tag.slice(tag.lastIndexOf("/") + 1) : tag;
    const taken = new Set((profiles ?? []).map((p) => p.name));
    let name = base;
    for (let i = 2; taken.has(name); i++) name = `${base} (${i})`;
    const nextPriority = (profiles ?? []).reduce((max, p) => Math.max(max, p.priority), 0) + 1;
    setDraft({ name, format: "ollama", base_url: "http://127.0.0.1:11434", model: tag, api_key: "", priority: nextPriority, rate_rpm: 0 });
    setError("");
  };

  if (unavailable) {
    return (
      <div className="panel">
        <p><b>LLM profiles need the v2 engine (PostgreSQL).</b></p>
        <p className="muted small">Start the console with <span className="mono">ZERQON_DB=postgres</span>; the double-click launcher does this automatically.</p>
      </div>
    );
  }

  const healthFor = (name: string): LLMHealth | undefined => health.find((h) => h.profile === name);
  // Completion tags only: an embedding model in the provider chain would
  // answer every chat call with a vector and fail the run.
  const localModels = models.filter((m) => !/embed/i.test(m));

  return (
    <>
      <header className="page-head">
        <div>
          <h2>LLM profiles</h2>
          <p className="muted small">
            The provider chain every engine agent calls. Lower priority runs first; on failure the next
            profile takes over (A/B rotation spreads workers). Keys are sealed at rest - only a hint is shown.
            ZERQON ships with no profiles, providers, models or API keys; add your own below.
          </p>
        </div>
        <div className="row-actions">
          <button className="btn-back" onClick={() => void probe()} disabled={probing}>{probing ? "probing…" : "Probe all"}</button>
          <button className="btn-primary small" onClick={() => setDraft({ ...emptyDraft })}>+ Add profile</button>
        </div>
      </header>

      {error && <p className="chip err" style={{ display: "inline-block", marginBottom: 8 }}>{error}</p>}

      {draft && (
        <div className="panel panel-pad">
          <h3>{draft.id ? "Edit profile" : "New profile"}</h3>
          <div className="grid" style={{ gridTemplateColumns: "1fr 1fr 1fr 1fr", gap: 8 }}>
            <label className="muted small">name
              <input value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} style={{ width: "100%" }} />
            </label>
            <label className="muted small">format
              <select value={draft.format} onChange={(e) => setDraft({ ...draft, format: e.target.value as LLMProfile["format"] })} style={{ width: "100%" }}>
                {FORMATS.map((x) => <option key={x.f} value={x.f}>{x.label}</option>)}
              </select>
            </label>
            <label className="muted small">base url
              <input className="mono" value={draft.base_url} onChange={(e) => setDraft({ ...draft, base_url: e.target.value })} placeholder="https://your-provider.example/v1" style={{ width: "100%" }} />
            </label>
            <label className="muted small">model
              <input className="mono" list="zerqon-profile-models" value={draft.model} onChange={(e) => setDraft({ ...draft, model: e.target.value })} style={{ width: "100%" }} />
            </label>
            <label className="muted small">api key {draft.id && <span className="mono">({profiles?.find((p) => p.id === draft.id)?.key_hint || "none"})</span>}
              <input className="mono" type="password" value={draft.api_key} onChange={(e) => setDraft({ ...draft, api_key: e.target.value })} placeholder={draft.id ? "leave empty to keep" : "sk-…"} style={{ width: "100%" }} />
            </label>
            <label className="muted small">priority
              <input type="number" min={0} value={draft.priority} onChange={(e) => setDraft({ ...draft, priority: Number(e.target.value) })} style={{ width: "100%" }} />
            </label>
            <label className="muted small">rate limit (req/min)
              <input type="number" min={0} value={draft.rate_rpm} onChange={(e) => setDraft({ ...draft, rate_rpm: Number(e.target.value) })} style={{ width: "100%" }} />
            </label>
            <div style={{ display: "flex", gap: 8, alignItems: "flex-end" }}>
              <button className="primary" disabled={!draft.name.trim() || !draft.model.trim()} onClick={() => void save()}>Save</button>
              <button className="btn-back" onClick={() => setDraft(null)}>Cancel</button>
            </div>
          </div>
          <p className="muted small">Hosted providers require an api key; ollama is keyless.</p>
          <datalist id="zerqon-profile-models">
            {localModels.map((m) => <option key={m} value={m} />)}
          </datalist>
        </div>
      )}

      {profiles === null && <p className="muted small">loading…</p>}
      {profiles !== null && profiles.length === 0 && (
        <div className="panel">
          <p className="muted small">
            No profiles yet - add your own provider above. ZERQON ships with no LLM provider,
            model or API key configured. The v1 advisory AI (Settings → Local AI) is
            independent and also requires your own endpoint and model.
          </p>
        </div>
      )}

      {profiles !== null && profiles.length > 0 && (
        <div className="panel" style={{ marginBottom: 12 }}>
          <h3>Profiles ({profiles.length})</h3>
          <div style={{ overflowX: "auto" }}>
            <table style={{ width: "100%" }}>
              <thead>
                <tr><th></th><th>model</th><th>priority</th><th>rate</th><th>health</th><th style={{ textAlign: "right" }}></th></tr>
              </thead>
              <tbody>
                {profiles.map((p) => {
                  const h = healthFor(p.name);
                  return (
                    <tr key={p.id}>
                      <td>
                        <div>
                          <button className="btn-icon" title="set as active" onClick={() => void activate(p.id)}>
                            {p.active ? "★" : "☆"}
                          </button>{" "}
                          <b>{p.name}</b> <span className="chip">{p.format}</span>
                          {p.active && <span className="chip ok">active</span>}
                        </div>
                        <div className="muted small mono">{p.base_url || "-"}</div>
                        {p.key_hint && <div className="muted small mono">key {p.key_hint}</div>}
                      </td>
                      <td className="mono small">{p.model}</td>
                      <td className="mono small">{p.priority}</td>
                      <td className="mono small">{p.rate_rpm ? `${p.rate_rpm}/min` : "-"}</td>
                      <td>
                        {h === undefined
                          ? <span className="muted small">not probed</span>
                          : h.ok
                            ? <span className="chip ok">healthy</span>
                            : <span className="chip err" title={h.error}>tripped</span>}
                      </td>
                      <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                        <button className="btn-back small" onClick={() => setDraft({ id: p.id, name: p.name, format: p.format, base_url: p.base_url ?? "", model: p.model, api_key: "", priority: p.priority, rate_rpm: p.rate_rpm ?? 0 })}>edit</button>{" "}
                        <button className="btn-back small danger" onClick={() => void remove(p.id)}>delete</button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {localModels.length > 0 && (
        <div className="panel panel-pad">
          <h3>Installed on this endpoint</h3>
          <p className="muted small" style={{ marginTop: -6, marginBottom: 10 }}>
            Keyless local tags Ollama reports. Click one to prefill a profile - it joins the chain
            last, so the current provider still runs first.
          </p>
          <div className="pchips">
            {localModels.map((m) => (
              <button key={m} type="button" className="pchip" title={`prefill a profile for ${m}`}
                onClick={() => startFrom(m)}>
                {m.includes("/") ? m.slice(m.lastIndexOf("/") + 1) : m}
              </button>
            ))}
          </div>
        </div>
      )}

      {usage !== null && usage.length > 0 && (
        <div className="panel">
          <h3>Recent usage</h3>
          <div style={{ overflowX: "auto" }}>
            <table style={{ width: "100%" }}>
              <thead>
                <tr><th>at</th><th>role</th><th>model</th><th>in</th><th>out</th><th>cache</th><th>task</th></tr>
              </thead>
              <tbody>
                {usage.map((u) => (
                  <tr key={u.id}>
                    <td className="muted small">{u.at ? new Date(u.at).toLocaleString() : ""}</td>
                    <td className="small">{u.role}</td>
                    <td className="mono small">{u.model}</td>
                    <td className="mono small">{u.tokens_in}</td>
                    <td className="mono small">{u.tokens_out}</td>
                    <td className="mono small">{u.cache_read}</td>
                    <td className="muted small mono">{u.task_id ? u.task_id.slice(0, 8) : ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </>
  );
}
