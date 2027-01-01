import { useCallback, useEffect, useState } from "react";
import { Help } from "../components/frame";
import { useErrorToast } from "../components/toast";
import { confirmDelete } from "../components/confirm";
import { useKept } from "../hooks/useKept";
import { api, type LLMHealth, type LLMProbeResult, type LLMProfile, type LLMUsageRow } from "../api";

// LLM profiles (gap-closure G2.1): the providers the v2 engine calls.
// The starred card is the active model (exclusive); priority orders the
// fallback chain only when no profile is starred. Keys are
// sealed server-side and shown only as hints. Provider presets (OpenAI,
// Claude, DeepSeek, NVIDIA NIM, ...) prefill the wire format and endpoint;
// "Custom" keeps any OpenAI- or Anthropic-compatible relay.

type Format = LLMProfile["format"];

type Preset = {
  key: string;
  label: string;
  format: Format;
  base_url: string;
  model_hint?: string;
  note?: string;
};

const PRESETS: Preset[] = [
  { key: "nim", label: "NVIDIA NIM", format: "openai", base_url: "https://integrate.api.nvidia.com/v1", model_hint: "z-ai/glm-5.3-flash", note: "OpenAI-compatible; key starts with nvapi-. Fetch models to pick the exact slug." },
  { key: "openai", label: "OpenAI", format: "openai", base_url: "https://api.openai.com/v1" },
  { key: "claude", label: "Claude (Anthropic)", format: "anthropic", base_url: "https://api.anthropic.com" },
  { key: "deepseek", label: "DeepSeek", format: "openai", base_url: "https://api.deepseek.com", model_hint: "deepseek-chat" },
  { key: "openrouter", label: "OpenRouter", format: "openai", base_url: "https://openrouter.ai/api/v1" },
  { key: "groq", label: "Groq", format: "openai", base_url: "https://api.groq.com/openai/v1" },
  { key: "mistral", label: "Mistral", format: "openai", base_url: "https://api.mistral.ai/v1" },
  { key: "xai", label: "xAI (Grok)", format: "openai", base_url: "https://api.x.ai/v1" },
  { key: "gemini", label: "Google Gemini", format: "openai", base_url: "https://generativelanguage.googleapis.com/v1beta/openai", note: "Gemini's OpenAI-compatible endpoint." },
  { key: "ollama", label: "Ollama (local)", format: "ollama", base_url: "http://127.0.0.1:11434", note: "Keyless." },
  { key: "custom-openai", label: "Custom OpenAI-compatible", format: "openai", base_url: "" },
  { key: "custom-anthropic", label: "Custom Anthropic-compatible", format: "anthropic", base_url: "" },
];

type Draft = {
  id?: string;
  name: string;
  format: Format;
  base_url: string;
  model: string;
  api_key: string;
  priority: number;
  rate_rpm: number;
  max_tokens: number;
};

const emptyDraft: Draft = { name: "", format: "anthropic", base_url: "", model: "", api_key: "", priority: 1, rate_rpm: 0, max_tokens: 0 };

export function LLMScreen() {
  const [profiles, setProfiles] = useState<LLMProfile[] | null>(null);
  const [health, setHealth] = useState<LLMHealth[]>([]);
  const [usage, setUsage] = useState<LLMUsageRow[] | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [error, setError] = useState("");
  useErrorToast(error);
  const [draft, setDraft] = useKept<Draft | null>("llm.draft", null);
  const [showKey, setShowKey] = useState(false);
  // Draft probe result (Test before save) and its model list.
  const [draftProbe, setDraftProbe] = useState<LLMProbeResult | null>(null);
  const [draftProbing, setDraftProbing] = useState(false);
  // Per-row probe results and fetched model lists.
  const [rowProbe, setRowProbe] = useState<Record<string, LLMProbeResult | "loading">>({});
  const [rowModels, setRowModels] = useState<Record<string, string[]>>({});
  const [probing, setProbing] = useState(false);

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

  const probeAll = async () => {
    setProbing(true);
    try {
      setHealth(await api.llmHealth());
    } catch (e) {
      setError(String(e));
    } finally {
      setProbing(false);
    }
  };

  const probeRow = async (id: string) => {
    setRowProbe((m) => ({ ...m, [id]: "loading" }));
    try {
      const r = await api.probeLLMProfile(id);
      setRowProbe((m) => ({ ...m, [id]: r }));
    } catch (e) {
      setRowProbe((m) => ({ ...m, [id]: { ok: false, error: String(e), native_tools: false } }));
    }
  };

  const fetchRowModels = async (id: string) => {
    try {
      const r = await api.llmProfileModels(id);
      setRowModels((m) => ({ ...m, [id]: r.models ?? [] }));
    } catch (e) {
      setRowProbe((m) => ({ ...m, [id]: { ok: false, error: String(e), native_tools: false } }));
    }
  };

  const testDraft = async () => {
    if (!draft) return;
    setDraftProbing(true);
    setDraftProbe(null);
    try {
      setDraftProbe(await api.testLLMProfileDraft({
        id: draft.id, format: draft.format, base_url: draft.base_url.trim(), model: draft.model.trim(), api_key: draft.api_key || undefined,
      }));
    } catch (e) {
      setDraftProbe({ ok: false, error: String(e).replace(/^\d+: /, ""), native_tools: false });
    } finally {
      setDraftProbing(false);
    }
  };

  const save = async () => {
    if (!draft) return;
    setError("");
    const base = { name: draft.name.trim(), format: draft.format, base_url: draft.base_url.trim(), model: draft.model.trim(), priority: draft.priority, rate_rpm: draft.rate_rpm, max_tokens: draft.max_tokens };
    try {
      if (draft.id) {
        await api.updateLLMProfile(draft.id, { ...base, api_key: draft.api_key || undefined });
      } else {
        await api.createLLMProfile({ ...base, api_key: draft.api_key || undefined });
      }
      setDraft(null);
      setDraftProbe(null);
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
    const name = profiles?.find((p) => p.id === id)?.name ?? "this profile";
    if (!(await confirmDelete(`Delete the model profile "${name}"?`, "Its saved key is deleted too. This cannot be undone."))) return;
    try {
      await api.deleteLLMProfile(id);
      await load();
    } catch (e) {
      setError(String(e));
    }
  };

  // Preset → prefilled draft. The name stays editable; defaults to the
  // preset label so two profiles of one provider stay distinguishable.
  const startFromPreset = (p: Preset) => {
    const taken = new Set((profiles ?? []).map((x) => x.name));
    let name = p.label;
    for (let i = 2; taken.has(name); i++) name = `${p.label} (${i})`;
    const nextPriority = (profiles ?? []).reduce((max, x) => Math.max(max, x.priority), 0) + 1;
    setDraft({ ...emptyDraft, name, format: p.format, base_url: p.base_url, priority: nextPriority });
    setDraftProbe(null);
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
  const savedKeyHint = draft?.id ? profiles?.find((p) => p.id === draft.id)?.key_hint ?? "" : "";

  return (
    <>
      <header className="scr-head">
        <h2>LLM profiles</h2>
        <Help about="LLM profiles">
            The providers your engine agents and chat can call. The starred profile is the only
            model used - nothing else is dialed while it is active (transient errors are retried on
            the same model). Without a star, lower priority runs first and the next profile takes
            over on failure. Keys are sealed at rest - only a hint is shown. ZERQON ships with no
            profiles, providers, models or API keys; add your own below.
          </Help>
        <div className="end">
          <button className="b" onClick={() => void probeAll()} disabled={probing}>{probing ? "probing…" : "Probe all"}</button>
          <button className="b sm main" onClick={() => { setDraft((d) => (d && !d.id ? d : { ...emptyDraft })); setDraftProbe(null); }}>+ Add profile</button>
        </div>
      </header>

      {error && <p className="chip err" style={{ display: "inline-block", marginBottom: 8 }}>{error}</p>}

      {draft && (
        <div className="panel panel-pad">
          <h3>{draft.id ? "Edit profile" : "New profile"}</h3>
          {!draft.id && (
            <div style={{ marginBottom: 10 }}>
              <p className="muted small" style={{ margin: "0 0 6px" }}>Pick a provider to prefill the wire format and endpoint:</p>
              <div className="pchips">
                {PRESETS.map((p) => (
                  <button key={p.key} type="button" className={`pchip${draft.format === p.format && draft.base_url === p.base_url ? " on" : ""}`}
                    onClick={() => startFromPreset(p)}>
                    {p.label}
                  </button>
                ))}
              </div>
            </div>
          )}
          <div className="grid" style={{ gridTemplateColumns: "1fr 1fr 1fr 1fr", gap: 8 }}>
            <label className="muted small">name
              <input value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} style={{ width: "100%" }} />
            </label>
            <label className="muted small">wire format
              <select value={draft.format} onChange={(e) => setDraft({ ...draft, format: e.target.value as Format })} style={{ width: "100%" }}>
                <option value="openai">OpenAI-compatible (chat completions)</option>
                <option value="anthropic">Anthropic (Claude)</option>
                <option value="openai-responses">OpenAI Responses API</option>
                <option value="ollama">Ollama (keyless)</option>
              </select>
            </label>
            <label className="muted small">base url
              <input className="mono" value={draft.base_url} onChange={(e) => setDraft({ ...draft, base_url: e.target.value })} placeholder="https://api.openai.com/v1" style={{ width: "100%" }} />
            </label>
            <label className="muted small">model
              <input className="mono" list="zerqon-profile-models" value={draft.model} onChange={(e) => setDraft({ ...draft, model: e.target.value })} style={{ width: "100%" }} />
            </label>
            <label className="muted small">api key {draft.id && <span className="mono">({savedKeyHint ? `saved ${savedKeyHint}` : "none saved"})</span>}
              <span style={{ display: "flex", gap: 4 }}>
                <input className="mono" type={showKey ? "text" : "password"} value={draft.api_key} onChange={(e) => setDraft({ ...draft, api_key: e.target.value })} placeholder={draft.id ? (savedKeyHint ? `leave blank to keep saved key (${savedKeyHint})` : "leave blank to keep saved key") : "sk-... / nvapi-..."} style={{ width: "100%" }} />
                <button type="button" className="b" onClick={() => setShowKey(!showKey)}>{showKey ? "hide" : "show"}</button>
              </span>
              {draft.id && <span className="muted" style={{ display: "block", marginTop: 2 }}>Saved keys are never shown back. Leave this blank to keep the existing key; type here only to replace it.</span>}
            </label>
            <label className="muted small">priority
              <input type="number" min={0} value={draft.priority} onChange={(e) => setDraft({ ...draft, priority: Number(e.target.value) })} style={{ width: "100%" }} />
            </label>
            <label className="muted small">rate limit (req/min)
              <input type="number" min={0} value={draft.rate_rpm} onChange={(e) => setDraft({ ...draft, rate_rpm: Number(e.target.value) })} style={{ width: "100%" }} />
            </label>
            <label className="muted small" title="Completion cap for this profile. Reasoning models (GLM, DeepSeek-R, QwQ) spend 10k+ tokens thinking before the answer - set 16384 or 32768 if answers come back empty with only reasoning. 0 = the caller's default (16384).">
              max tokens
              <input type="number" min={0} step={1024} value={draft.max_tokens} onChange={(e) => setDraft({ ...draft, max_tokens: Number(e.target.value) })} style={{ width: "100%" }} />
            </label>
            <div style={{ display: "flex", gap: 8, alignItems: "flex-end" }}>
              <button className="b main" disabled={!draft.name.trim() || !draft.model.trim()} onClick={() => void save()}>Save</button>
              <button className="b" onClick={() => { setDraft(null); setDraftProbe(null); }}>Cancel</button>
            </div>
          </div>
          <div style={{ display: "flex", gap: 8, alignItems: "center", margin: "8px 0 4px" }}>
            <button className="b" disabled={draftProbing || !draft.model.trim()} onClick={() => void testDraft()}>
              {draftProbing ? "testing…" : "Test this profile"}
            </button>
            <span className="muted small">
              {draft.format === "ollama" ? "Ollama is keyless; hosted providers need an api key." : "Test checks the endpoint, lists models, and whether the model accepts tool calling."}
            </span>
          </div>
          {draftProbe && (
            <div className={`auth-result ${draftProbe.ok ? "ok" : "err"}`}>
              <b>{draftProbe.ok ? "✓ reachable" : "✗ not reachable"}</b>
              <p className="muted small">
                {draftProbe.ok
                  ? `${draftProbe.models?.length ?? 0} model(s) listed · ${draftProbe.native_tools ? "native tool calling: yes" : "native tool calling: no (chat falls back to the JSON contract; autonomous runs use the tool envelope)"}`
                  : draftProbe.error}
              </p>
            </div>
          )}
          <datalist id="zerqon-profile-models">
            {(draftProbe?.models ?? []).map((m) => <option key={m} value={m} />)}
          </datalist>
        </div>
      )}

      {profiles === null && <p className="muted small">loading…</p>}
      {profiles !== null && profiles.length === 0 && (
        <div className="panel">
          <p className="muted small">
            No profiles yet - pick a provider above (OpenAI, Claude, DeepSeek, NVIDIA NIM, ...) and add
            your own API key. ZERQON ships with no LLM provider, model or API key configured. The v1
            advisory AI (Settings → Local AI) is independent and also requires your own endpoint and model.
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
                  const rp = rowProbe[p.id];
                  const models = rowModels[p.id];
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
                      <td className="mono small">{p.rate_rpm ? `${p.rate_rpm}/min` : "-"}{p.max_tokens ? ` · ${p.max_tokens} tok` : ""}</td>
                      <td>
                        {h === undefined
                          ? <span className="muted small">not probed</span>
                          : h.ok
                            ? <span className="chip ok">healthy</span>
                            : <span className="chip err" title={h.error}>tripped</span>}
                        {rp === "loading" && <div className="muted small">probing…</div>}
                        {rp && rp !== "loading" && (
                          <div className="muted small" title={rp.error}>
                            {rp.ok ? <span className="chip ok">test ok</span> : <span className="chip err" title={rp.error}>test failed</span>}
                            {" "}{rp.native_tools ? "tools: yes" : rp.ok ? "tools: no" : ""}
                          </div>
                        )}
                      </td>
                      <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                        <button className="b sm" onClick={() => void probeRow(p.id)}>test</button>{" "}
                        <button className="b sm" title="list the provider's models"
                          onClick={() => void fetchRowModels(p.id)}>
                          models{models ? ` (${models.length})` : ""}
                        </button>{" "}
                        <button className="b sm" onClick={() => { setDraft({ id: p.id, name: p.name, format: p.format, base_url: p.base_url ?? "", model: p.model, api_key: "", priority: p.priority, rate_rpm: p.rate_rpm ?? 0, max_tokens: p.max_tokens ?? 0 }); setDraftProbe(null); }}>edit</button>{" "}
                        <button className="b sm danger" onClick={() => void remove(p.id)}>delete</button>
                        {models && models.length > 0 && (
                          <div className="pchips" style={{ justifyContent: "flex-end", marginTop: 4 }}>
                            {models.slice(0, 8).map((m) => (
                              <button key={m} type="button" className="pchip"
                                onClick={() => setDraft({ id: p.id, name: p.name, format: p.format, base_url: p.base_url ?? "", model: m, api_key: "", priority: p.priority, rate_rpm: p.rate_rpm ?? 0, max_tokens: p.max_tokens ?? 0 })}>
                                {m}
                              </button>
                            ))}
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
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
