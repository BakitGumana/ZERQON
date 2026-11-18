import { useEffect, useState } from "react";
import { api, defaultScanOptions, type ScanOptions, type Workspace } from "../api";

// Settings v2: a control room instead of an input wall. Five sub-tabs
// (Workspaces, Scan defaults, Stealth & WAF, Authenticated, Network & OOB),
// sliders with live values, a politeness meter, presets, real toggle
// switches, and an auth test that actually verifies credentials against
// the target. The Workspaces tab (Session 3a) manages scope documents and
// the asset-value context that drives impact phrasing.

type Tab = "workspaces" | "defaults" | "stealth" | "auth" | "network";

type SetOpt = <K extends keyof ScanOptions>(k: K, v: ScanOptions[K]) => void;

export function SettingsScreen(props: {
  opts: ScanOptions;
  setOpt: SetOpt;
  lastTarget: string;
  workspaces?: Workspace[];
  activeWs?: string;
  onWsChanged?: () => void;
}) {
  const [tab, setTab] = useState<Tab>("defaults");
  const { opts, setOpt } = props;

  return (
    <>
      <h2 className="sect">Settings</h2>
      <p className="muted small" style={{ marginBottom: 14 }}>
        Per-scan defaults used by the GO button. Saved automatically in this browser.
      </p>
      <div className="tabs" style={{ marginBottom: 16 }}>
        {([["workspaces", "Workspaces"], ["defaults", "Scan defaults"], ["stealth", "Stealth & WAF"], ["auth", "Authenticated"], ["network", "Network & OOB"]] as Array<[Tab, string]>).map(([k, label]) => (
          <div key={k} className={`tab ${tab === k ? "active" : ""}`} onClick={() => setTab(k)}>{label}</div>
        ))}
      </div>

      {tab === "workspaces" && (
        <WorkspacesTab workspaces={props.workspaces} activeWs={props.activeWs} onWsChanged={props.onWsChanged} />
      )}
      {tab === "defaults" && <DefaultsTab opts={opts} setOpt={setOpt} />}
      {tab === "stealth" && <StealthTab opts={opts} setOpt={setOpt} />}
      {tab === "auth" && <AuthTab opts={opts} setOpt={setOpt} lastTarget={props.lastTarget} />}
      {tab === "network" && <NetworkTab opts={opts} setOpt={setOpt} />}
    </>
  );
}

/* ---------- workspaces (Session 3a) ---------- */

function WorkspacesTab(props: { workspaces?: Workspace[]; activeWs?: string; onWsChanged?: () => void }) {
  const [wss, setWss] = useState<Workspace[]>(props.workspaces ?? []);
  const [editing, setEditing] = useState<string>(""); // workspace id being edited
  const [name, setName] = useState("");
  const [scopeDoc, setScopeDoc] = useState("");
  const [assetCtx, setAssetCtx] = useState("");
  const [creating, setCreating] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    api.listWorkspaces().then(setWss).catch(() => setWss([]));
  }, []);

  const reload = () => {
    api.listWorkspaces().then(setWss).catch(() => setWss([]));
    props.onWsChanged?.();
  };

  const startEdit = (w: Workspace) => {
    setEditing(w.id);
    setCreating(false);
    setName(w.name);
    setScopeDoc(w.scope_doc);
    setAssetCtx(w.asset_context);
  };

  const save = async (id: string) => {
    setErr("");
    try {
      if (id === "new") {
        await api.createWorkspace({ name: name.trim(), scope_doc: scopeDoc, asset_context: assetCtx });
      } else {
        await api.updateWorkspace(id, { name: name.trim(), scope_doc: scopeDoc, asset_context: assetCtx });
      }
      setEditing("");
      setCreating(false);
      reload();
    } catch (e) {
      setErr(String(e));
    }
  };

  const remove = async (id: string) => {
    setErr("");
    try {
      await api.deleteWorkspace(id);
      reload();
    } catch (e) {
      setErr(String(e));
    }
  };

  return (
    <div className="set-grid">
      <Card title="Workspaces">
        <p className="muted small">
          A workspace groups one program's scans. Its <b>asset-value context</b> ("fintech LMS holding 40,000
          student PII records") is what the engine uses to phrase impact: chains, reports and bounty exports
          lead with what the target actually holds, not with severity labels.
        </p>
        {err && <div className="panel err mono small">{err}</div>}
        <div className="ws-list">
          {wss.map((w) => (
            <div key={w.id} className="ws-row">
              {editing === w.id || (creating && w.id === "new") ? (
                <div className="ws-edit">
                  <label className="set-card-label">
                    Name
                    <input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme program" />
                  </label>
                  <label className="set-card-label">
                    Scope document
                    <input type="text" value={scopeDoc} onChange={(e) => setScopeDoc(e.target.value)} placeholder="*.acme.com + api.acme.com (authorized)" />
                  </label>
                  <label className="set-card-label">
                    Asset-value context (impact economics)
                    <textarea
                      value={assetCtx}
                      onChange={(e) => setAssetCtx(e.target.value)}
                      placeholder="fintech LMS holding 40,000 student PII records"
                      rows={2}
                    />
                  </label>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button className="btn-primary" onClick={() => void save(creating ? "new" : w.id)}>Save</button>
                    <button className="btn-back" onClick={() => { setEditing(""); setCreating(false); }}>Cancel</button>
                  </div>
                </div>
              ) : (
                <div className="ws-view">
                  <div>
                    <b>{w.name}</b>
                    {w.id === "default" && <span className="chip info" style={{ marginLeft: 8 }}>default</span>}
                    <div className="mono small muted">{w.asset_context || "no asset context"}</div>
                    {w.scope_doc && <div className="mono small muted">scope: {w.scope_doc}</div>}
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button className="btn-curl" onClick={() => startEdit(w)}>Edit</button>
                    {w.id !== "default" && (
                      <button className="btn-stop" onClick={() => void remove(w.id)}>Delete</button>
                    )}
                  </div>
                </div>
              )}
            </div>
          ))}
          {creating && (
            <div className="ws-row">
              <div className="ws-edit">
                <label className="set-card-label">
                  Name
                  <input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme program" />
                </label>
                <label className="set-card-label">
                  Scope document
                  <input type="text" value={scopeDoc} onChange={(e) => setScopeDoc(e.target.value)} placeholder="*.acme.com + api.acme.com (authorized)" />
                </label>
                <label className="set-card-label">
                  Asset-value context (impact economics)
                  <textarea
                    value={assetCtx}
                    onChange={(e) => setAssetCtx(e.target.value)}
                    placeholder="fintech LMS holding 40,000 student PII records"
                    rows={2}
                  />
                </label>
                <div style={{ display: "flex", gap: 8 }}>
                  <button className="btn-primary" onClick={() => void save("new")}>Create</button>
                  <button className="btn-back" onClick={() => setCreating(false)}>Cancel</button>
                </div>
              </div>
            </div>
          )}
          {!creating && (
            <button
              className="btn-secondary"
              onClick={() => {
                setCreating(true);
                setEditing("");
                setName("");
                setScopeDoc("");
                setAssetCtx("");
              }}
            >
              + New workspace
            </button>
          )}
        </div>
      </Card>
    </div>
  );
}

/* ---------- shared bits ---------- */

function Card(props: { title: string; children: React.ReactNode }) {
  return (
    <div className="panel set-card">
      <h3>{props.title}</h3>
      {props.children}
    </div>
  );
}

function Slider(props: {
  label: string; value: number; min: number; max: number; step: number;
  hint: (v: number) => string; onChange: (v: number) => void;
}) {
  const pct = ((props.value - props.min) / (props.max - props.min)) * 100;
  return (
    <div className="sld-row">
      <div className="sld-head">
        <span>{props.label}</span>
        <span className="mono sld-val">{props.value}</span>
      </div>
      <input
        type="range" min={props.min} max={props.max} step={props.step} value={props.value}
        style={{ background: `linear-gradient(to right, var(--primary) ${pct}%, rgba(255,255,255,0.1) ${pct}%)` }}
        onChange={(e) => props.onChange(Number(e.target.value))}
      />
      <div className="sld-hint muted small">{props.hint(props.value)}</div>
    </div>
  );
}

function Switch(props: {
  label: string; desc: string; checked: boolean; onChange: (v: boolean) => void; dimmed?: boolean;
}) {
  return (
    <label className={`sw-row ${props.dimmed ? "dimmed" : ""}`}>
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

/* ---------- scan defaults ---------- */

const PRESETS: Record<string, { rate: number; concurrency: number; timeout: number; label: string }> = {
  polite: { rate: 1, concurrency: 2, timeout: 15, label: "Polite" },
  balanced: { rate: 2, concurrency: 5, timeout: 10, label: "Balanced" },
  aggressive: { rate: 10, concurrency: 10, timeout: 8, label: "Aggressive" },
};

function posture(rate: number, concurrency: number): { cls: string; label: string; hint: string } {
  if (rate <= 2 && concurrency <= 3) return { cls: "ok", label: "Polite", hint: "safe for fragile shared servers" };
  if (rate <= 6 && concurrency <= 6) return { cls: "warn", label: "Moderate", hint: "fine for most sites, watch 429s" };
  return { cls: "crit", label: "Aggressive", hint: "expect WAF pushback and temp bans" };
}

function DefaultsTab({ opts, setOpt }: { opts: ScanOptions; setOpt: SetOpt }) {
  const activePreset = (Object.keys(PRESETS) as string[]).find(
    (k) => PRESETS[k].rate === opts.rate && PRESETS[k].concurrency === opts.concurrency && PRESETS[k].timeout === opts.timeout,
  );
  const post = posture(opts.rate, opts.concurrency);
  const perMin = Math.round(opts.rate * 60);

  return (
    <div className="set-grid">
      <Card title="Presets">
        <div className="pchips">
          {(Object.keys(PRESETS) as string[]).map((k) => (
            <span
              key={k}
              className={`pchip ${activePreset === k ? "on" : ""}`}
              onClick={() => {
                setOpt("rate", PRESETS[k].rate);
                setOpt("concurrency", PRESETS[k].concurrency);
                setOpt("timeout", PRESETS[k].timeout);
              }}
            >
              {PRESETS[k].label}
            </span>
          ))}
          <span className="pchip-ghost" onClick={() => {
            setOpt("rate", defaultScanOptions.rate);
            setOpt("concurrency", defaultScanOptions.concurrency);
            setOpt("timeout", defaultScanOptions.timeout);
            setOpt("max_requests", defaultScanOptions.max_requests);
            setOpt("max_pages", defaultScanOptions.max_pages);
          }}>↺ reset</span>
        </div>
        <p className="muted small" style={{ marginTop: 10 }}>
          A preset sets rate, concurrency and timeout together. Aggressive is a real starting
          point — the politeness meter and the permission flow still guard the scan.
        </p>
      </Card>

      <Card title="Request profile">
        <Slider label="Rate (req/s)" value={opts.rate} min={0.5} max={20} step={0.5}
          hint={(v) => (v <= 2 ? `${v} — polite` : v <= 6 ? `${v} — moderate` : `${v} — aggressive`)}
          onChange={(v) => setOpt("rate", v)} />
        <Slider label="Concurrency" value={opts.concurrency} min={1} max={20} step={1}
          hint={(v) => `${v} parallel ${v === 1 ? "worker" : "workers"} per module`}
          onChange={(v) => setOpt("concurrency", v)} />
        <Slider label="Timeout (s)" value={opts.timeout} min={2} max={60} step={1}
          hint={(v) => `${v}s per request${v < 6 ? " — tight, slow targets may time out" : ""}`}
          onChange={(v) => setOpt("timeout", v)} />
      </Card>

      <Card title="Politeness meter">
        <div className={`posture ${post.cls}`}>
          <span className="posture-dot" />
          <div>
            <div className="posture-label">{post.label}</div>
            <div className="muted small">{post.hint}</div>
          </div>
        </div>
        <div className="kv" style={{ marginTop: 12 }}>
          <div>≈ <b className="mono">{perMin}</b> requests / minute</div>
          <div>≈ <b className="mono">{opts.max_requests.toLocaleString()}</b> request budget (hard cap)</div>
          <div>≈ <b className="mono">{opts.max_pages}</b> pages crawled</div>
        </div>
        <label style={{ display: "flex", flexDirection: "column", gap: 5, marginTop: 12, fontSize: 12, color: "var(--muted)" }}>
          Max requests
          <input type="number" min={1} className="mono" value={opts.max_requests} onChange={(e) => setOpt("max_requests", Number(e.target.value))} />
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 5, marginTop: 4, fontSize: 12, color: "var(--muted)" }}>
          Max pages
          <input type="number" min={1} className="mono" value={opts.max_pages} onChange={(e) => setOpt("max_pages", Number(e.target.value))} />
        </label>
      </Card>
    </div>
  );
}

/* ---------- stealth & waf ---------- */

const STEALTH_ITEMS: Array<{ key: keyof ScanOptions; label: string; desc: string }> = [
  { key: "waf_evasion", label: "WAF evasion preset", desc: "master switch — enables the whole bundle below with sane values" },
  { key: "randomize_headers", label: "Randomize headers", desc: "browser-realistic noise headers on every request" },
  { key: "rotate_referer", label: "Rotate Referer", desc: "search-engine referers so hits look like inbound traffic" },
  { key: "human_timing", label: "Human timing", desc: "occasional 2-5s reading pauses between requests" },
  { key: "auto_backoff", label: "Auto-backoff", desc: "back off automatically on 403/429/503 instead of hammering" },
  { key: "waf_adapt", label: "WAF-adapt", desc: "escalate payload encoding when a WAF blocks probes" },
  { key: "param_pollution", label: "Parameter pollution", desc: "duplicate params (benign + payload) to confuse filters" },
  { key: "normalize_paths", label: "Normalize paths", desc: "vary path shapes (trailing slash, case, dot segments)" },
  { key: "rotate_protocol", label: "Rotate HTTP/1.1 ⇄ 2", desc: "alternate protocol version per request" },
  { key: "chunked", label: "Chunked bodies", desc: "chunked transfer encoding hides body length from WAFs" },
  { key: "pad_requests", label: "Pad requests", desc: "pad urlencoded bodies past WAF inspection limits" },
  { key: "tls_rotate", label: "Rotate TLS/JA3", desc: "browser TLS fingerprints (Chrome/Firefox/Safari), HTTP/1.1" },
];

function StealthTab({ opts, setOpt }: { opts: ScanOptions; setOpt: SetOpt }) {
  return (
    <div className="set-grid">
      <Card title="Techniques">
        <div className="sw-list">
          {STEALTH_ITEMS.map((it) => (
            <Switch
              key={String(it.key)}
              label={it.label}
              desc={it.desc}
              checked={Boolean(opts[it.key])}
              dimmed={it.key !== "waf_evasion" && !opts.waf_evasion}
              onChange={(v) => setOpt(it.key, v as never)}
            />
          ))}
        </div>
      </Card>
      <Card title="Payloads">
        <label className="set-card-label">
          Payload encoding
          <select value={opts.payload_encoding} onChange={(e) => setOpt("payload_encoding", e.target.value)}>
            <option value="">none</option>
            <option value="url">url</option>
            <option value="double_url">double url</option>
            <option value="case">case</option>
            <option value="comments">comments</option>
            <option value="unicode">unicode</option>
            <option value="hex">hex</option>
            <option value="all">all (cycle)</option>
          </select>
        </label>
        <p className="muted small">
          With <b>WAF-adapt</b> on, an escalated encoding level overrides this when probes get
          blocked. <b>All</b> cycles every technique so each probe goes out shaped differently.
        </p>
      </Card>
    </div>
  );
}

/* ---------- authenticated ---------- */

function AuthTab({ opts, setOpt, lastTarget }: { opts: ScanOptions; setOpt: SetOpt; lastTarget: string }) {
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState<{ logged_in: boolean; notes?: string } | null>(null);
  const [testTarget, setTestTarget] = useState(lastTarget);

  const runTest = () => {
    if (!testTarget) return;
    setTesting(true);
    setResult(null);
    api.authTest({
      target: testTarget,
      auth_cookie: opts.auth_cookie,
      auth_login_url: opts.auth_login_url,
      auth_username: opts.auth_username,
      auth_password: opts.auth_password,
    })
      .then(setResult)
      .catch((e) => setResult({ logged_in: false, notes: String(e.message || e) }))
      .finally(() => setTesting(false));
  };

  return (
    <div className="set-grid">
      <Card title="Credentials">
        <label className="set-toggle" style={{ marginBottom: 14 }}>
          <input type="checkbox" checked={opts.auth_enabled} onChange={(e) => setOpt("auth_enabled", e.target.checked)} />
          Enable authenticated testing
        </label>

        <div className="pill-row" style={{ marginBottom: 12 }}>
          <span className={`pchip ${!opts.auth_login_url ? "on" : ""}`} onClick={() => setOpt("auth_login_url", "")}>Session cookie</span>
          <span className={`pchip ${opts.auth_login_url ? "on" : ""}`} onClick={() => setOpt("auth_login_url", opts.auth_login_url || "https://")}>Form login</span>
        </div>

        {!opts.auth_login_url ? (
          <>
            <label className="set-card-label">
              Cookie header value (role A)
              <input type="password" placeholder="MoodleSession=abc123; other=x" value={opts.auth_cookie}
                onChange={(e) => setOpt("auth_cookie", e.target.value)} disabled={!opts.auth_enabled} />
            </label>
            <label className="set-card-label">
              Second role's cookie (role B — optional, enables the multi-role A/B matrix)
              <input type="password" placeholder="session=…; a DIFFERENT role's cookie" value={opts.auth_cookie_b}
                onChange={(e) => setOpt("auth_cookie_b", e.target.value)} disabled={!opts.auth_enabled} />
            </label>
            <p className="muted small">
              With two roles configured, the auth_matrix module diffs access on privileged URLs:
              anonymous access to authenticated pages (high) and identical content across roles (medium)
              become findings; working separation is recorded as confirmation, not noise.
            </p>
          </>
        ) : (
          <>
            <label className="set-card-label">
              Login page URL
              <input type="text" placeholder="https://target/login" value={opts.auth_login_url}
                onChange={(e) => setOpt("auth_login_url", e.target.value)} disabled={!opts.auth_enabled} />
            </label>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
              <label className="set-card-label">
                Username
                <input type="text" value={opts.auth_username} onChange={(e) => setOpt("auth_username", e.target.value)} disabled={!opts.auth_enabled} />
              </label>
              <label className="set-card-label">
                Password
                <input type="password" value={opts.auth_password} onChange={(e) => setOpt("auth_password", e.target.value)} disabled={!opts.auth_enabled} />
              </label>
            </div>
          </>
        )}
      </Card>

      <Card title="Verify — no scan needed">
        <label className="set-card-label">
          Target to test against
          <input type="text" placeholder="https://target.example" value={testTarget}
            onChange={(e) => setTestTarget(e.target.value)} disabled={!opts.auth_enabled} />
        </label>
        <button className="btn-go" style={{ padding: "10px 22px", width: "100%" }}
          disabled={!opts.auth_enabled || !testTarget || testing}
          onClick={() => void runTest()}>
          {testing ? "testing…" : "Test login"}
        </button>
        {result && (
          <div className={`auth-result ${result.logged_in ? "ok" : "err"}`}>
            <b>{result.logged_in ? "✓ logged in" : "✗ not authenticated"}</b>
            <p className="muted small">{result.notes}</p>
          </div>
        )}
        <p className="muted small" style={{ marginTop: 10 }}>
          Runs the scanner's own login logic against the target — what the button reports is
          exactly what a scan will experience. Credentials stay local; reports never include them.
        </p>
      </Card>
    </div>
  );
}

/* ---------- network & oob ---------- */

function NetworkTab({ opts, setOpt }: { opts: ScanOptions; setOpt: SetOpt }) {
  return (
    <div className="set-grid">
      <Card title="Proxy">
        <label className="set-card-label">
          Proxy URL
          <input type="text" placeholder="http://127.0.0.1:8080" value={opts.proxy} onChange={(e) => setOpt("proxy", e.target.value)} />
        </label>
        <label className="set-card-label">
          Proxy pool (comma-separated, rotated per request)
          <input type="text" placeholder="http://p1:8080, http://p2:8080" value={opts.proxy_pool} onChange={(e) => setOpt("proxy_pool", e.target.value)} />
        </label>
        <label className="set-card-label">
          DNS-over-HTTPS resolver
          <input type="text" placeholder="https://cloudflare-dns.com/dns-query" value={opts.doh} onChange={(e) => setOpt("doh", e.target.value)} />
        </label>
      </Card>
      <Card title="Out-of-band callbacks">
        <label className="set-card-label">
          OOB domain (wildcard resolving to this machine)
          <input type="text" placeholder="canary.example" value={opts.oob_domain} onChange={(e) => setOpt("oob_domain", e.target.value)} />
        </label>
        <label className="set-card-label">
          OOB listener address
          <input type="text" placeholder="127.0.0.1:8943" value={opts.oob_listen} onChange={(e) => setOpt("oob_listen", e.target.value)} />
        </label>
        <p className="muted small">
          Needed only for blind-SSRF detection: the SSRF modules inject canary URLs on this
          domain and wait for the target to call back. Without it those modules skip honestly.
        </p>
      </Card>
      <Card title="CAPTCHA handling">
        <label className="set-card-label">
          When a CAPTCHA appears
          <select value={opts.captcha_action} onChange={(e) => setOpt("captcha_action", e.target.value)}>
            <option value="skip">skip (flag & continue)</option>
            <option value="pause">pause & retry</option>
            <option value="abort">abort scan</option>
          </select>
        </label>
        <p className="muted small">The scanner never solves CAPTCHAs — it reacts to them honestly.</p>
      </Card>
      <Card title="Completion webhook">
        <label className="set-card-label">
          Webhook URL (fired when a scan finishes)
          <input type="text" placeholder="https://discord.com/api/webhooks/… or your endpoint" value={opts.notify_webhook} onChange={(e) => setOpt("notify_webhook", e.target.value)} />
        </label>
        <label className="set-card-label">
          Payload style
          <select value={opts.notify_kind} onChange={(e) => setOpt("notify_kind", e.target.value)}>
            <option value="generic">generic JSON</option>
            <option value="discord">Discord</option>
            <option value="slack">Slack</option>
          </select>
        </label>
        <p className="muted small">
          Posts target, status, finding counts and the risk score. Best-effort - a webhook
          failure never affects the scan.
        </p>
      </Card>
      <Card title="Threat-feed enrichment (opt-in)">
        <label className="set-card-label">
          CISA KEV catalog URL (JSON)
          <input type="text" placeholder="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" value={opts.kev_feed ?? ""} onChange={(e) => setOpt("kev_feed", e.target.value)} />
        </label>
        <p className="muted small">
          OFF by default: the scanner makes no external calls unless you set this. When configured,
          one request downloads the Known Exploited Vulnerabilities catalog and CVE findings are
          annotated with real-world exploitation facts (date added, ransomware campaign use).
        </p>
      </Card>
    </div>
  );
}
