import { useCallback, useEffect, useRef, useState } from "react";
import { useKept } from "../hooks/useKept";
import { api, defaultScanOptions, type LLMConfig, type LLMTestResult, type SandboxPosture, type ScanOptions } from "../api";
import { Select } from "../components/select";
import { getTheme, setTheme, type ThemeName } from "../theme";

// Settings v2: a control room instead of an input wall. Four sub-tabs
// (Scan defaults, Stealth & WAF, Authenticated, Network & OOB), sliders
// with live values, a politeness meter, presets, real toggle switches,
// and an auth test that actually verifies credentials against the
// target. Workspaces live on their own screen (Session 6) - they are a
// first-class concept, not a setting.

type Tab = "defaults" | "stealth" | "auth" | "network" | "ai" | "sandbox" | "appearance";

type SetOpt = <K extends keyof ScanOptions>(k: K, v: ScanOptions[K]) => void;

export function SettingsScreen(props: {
  opts: ScanOptions;
  setOpt: SetOpt;
  lastTarget: string;
}) {
  const [tab, setTab] = useKept<Tab>("settings.tab", "defaults");
  const { opts, setOpt } = props;

  return (
    <>
      <header className="page-head">
        <div>
          <h2>Settings</h2>
          <p className="muted small">
            Per-scan defaults used by the GO button. Saved automatically in this browser.
            Local AI settings are stored on the server so the CLI and console share them.
          </p>
        </div>
      </header>
      <div className="tabs" role="tablist" aria-label="Settings sections">
        {([["defaults", "Scan defaults"], ["stealth", "Stealth & WAF"], ["auth", "Authenticated"], ["network", "Network & OOB"], ["ai", "Local AI"], ["sandbox", "Docker sandbox"], ["appearance", "Appearance"]] as Array<[Tab, string]>).map(([k, label]) => (
          <button
            key={k}
            type="button"
            role="tab"
            aria-selected={tab === k}
            className={`tab ${tab === k ? "active" : ""}`}
            onClick={() => setTab(k)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "appearance" && <AppearanceTab />}

      {tab === "defaults" && <DefaultsTab opts={opts} setOpt={setOpt} />}
      {tab === "stealth" && <StealthTab opts={opts} setOpt={setOpt} />}
      {tab === "auth" && <AuthTab opts={opts} setOpt={setOpt} lastTarget={props.lastTarget} />}
      {tab === "network" && <NetworkTab opts={opts} setOpt={setOpt} />}
      {tab === "ai" && <LocalAITab />}
      {tab === "sandbox" && <SandboxTab />}
    </>
  );
}

// SandboxTab: the docker level every bash/exec tier depends on - daemon,
// images, network headroom - with the build and clean actions.
function SandboxTab() {
  const [posture, setPosture] = useState<SandboxPosture | null>(null);
  const [busy, setBusy] = useState("");
  const [note, setNote] = useState("");

  const load = useCallback(() => {
    api.sandboxPosture().then(setPosture).catch((e) => setNote(String(e).replace(/^\d+: /, "")));
  }, []);
  useEffect(() => {
    load();
    const t = window.setInterval(load, 5000);
    return () => window.clearInterval(t);
  }, [load]);

  const setup = async () => {
    setBusy("setup");
    setNote("");
    try {
      await api.sandboxSetup();
    } catch (e) {
      setNote(String(e).replace(/^\d+: /, ""));
    } finally {
      setBusy("");
    }
  };

  const clean = async () => {
    setBusy("clean");
    setNote("");
    try {
      const r = await api.sandboxClean();
      setNote(`swept ${r.count} orphan network(s)`);
      load();
    } catch (e) {
      setNote(String(e).replace(/^\d+: /, ""));
    } finally {
      setBusy("");
    }
  };

  const row = (ok: boolean, okText: string, badText: string) => (
    <div className="set-card-label">
      <span className={`chip ${ok ? "ok" : "err"}`}>{ok ? "ok" : "missing"}</span>{" "}
      <span className="small">{ok ? okText : badText}</span>
    </div>
  );

  return (
    <div className="set-grid">
      <Card title="Docker sandbox">
        <p className="muted small" style={{ marginTop: 0 }}>
          bash, nmap, sqlmap and every offensive tool run inside this image; the egress sidecar is
          the task network's only exit. Anything broken here shows up as refused tools in the AI tiers.
        </p>
        {!posture ? (
          <p className="muted small">checking the daemon...</p>
        ) : (
          <>
            {row(posture.daemon, "Docker daemon is up", "Docker daemon is down: start Docker Desktop, or set ZERQON_SANDBOX=off")}
            {row(posture.worker_image, "Worker image built (zerqon-worker:dev)", "Worker image missing: bash/exec tools refuse until Setup builds it")}
            {row(posture.egress_image, "Egress sidecar built (zerqon-egress-proxy:dev)", "Egress sidecar missing: enforced egress downgrades to the open bridge")}
            <div className="set-card-label">
              <span className={`chip ${posture.headroom_ok ? "ok" : "err"}`}>{posture.task_networks} task networks</span>{" "}
              <span className="small">
                {posture.headroom_ok
                  ? "network headroom is fine"
                  : "network headroom exhausted: campaigns cannot create networks until orphans are swept"}
              </span>
            </div>
            {posture.building && <p className="muted small">building sandbox images... this can take a few minutes on a cold machine</p>}
            {posture.notes?.map((n, i) => (
              <p key={i} className="muted small" style={{ margin: "4px 0" }}>{n}</p>
            ))}
            {note && <p className="mono small">{note}</p>}
            <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
              <button className="btn-primary" disabled={busy !== "" || posture.building} onClick={() => void setup()}>
                Build images
              </button>
              <button className="btn-back" disabled={busy !== ""} onClick={() => void clean()}>
                Sweep orphan networks
              </button>
            </div>
          </>
        )}
      </Card>
    </div>
  );
}

/* ---------- workspaces moved to screens/workspaces.tsx (Session 6) ---------- */

/* ---------- appearance (theme switcher; the light palette ships in CSS) ---------- */

function AppearanceTab() {
  const [theme, setLocal] = useState<ThemeName>(getTheme());
  const pick = (name: ThemeName) => {
    setTheme(name);
    setLocal(name);
  };
  const opts: Array<[ThemeName, string, string]> = [
    ["dark", "Dark", "the default instrument - glass on graphite"],
    ["light", "Light", "daylight palette, same layout"],
    ["system", "System", "follow the OS, live"],
  ];
  return (
    <div className="panel set-card">
      <h3>Theme</h3>
      <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
        {opts.map(([name, label, desc]) => (
          <button
            key={name}
            className={theme === name ? "primary theme-opt on" : "btn-back theme-opt"}
            aria-pressed={theme === name}
            onClick={() => pick(name)}
          >
            <div className="theme-opt-name">{label}{theme === name ? " ✓" : ""}</div>
            <div className="theme-opt-desc">{desc}</div>
          </button>
        ))}
      </div>
      <p className="muted small" style={{ marginTop: 10 }}>
        Both palettes share one variable contract - every screen, button and panel
        switches with the theme. The choice persists in this browser.
      </p>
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
        style={{ background: `linear-gradient(to right, var(--primary) ${pct}%, rgba(255, 255, 255, 0.1) ${pct}%)` }}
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
          point - the politeness meter still guards the scan.
        </p>
      </Card>

      <Card title="Request profile">
        <Slider label="Rate (req/s)" value={opts.rate} min={0.5} max={20} step={0.5}
          hint={(v) => (v <= 2 ? `${v} - polite` : v <= 6 ? `${v} - moderate` : `${v} - aggressive`)}
          onChange={(v) => setOpt("rate", v)} />
        <Slider label="Concurrency" value={opts.concurrency} min={1} max={20} step={1}
          hint={(v) => `${v} parallel ${v === 1 ? "worker" : "workers"} per module`}
          onChange={(v) => setOpt("concurrency", v)} />
        <Slider label="Timeout (s)" value={opts.timeout} min={2} max={60} step={1}
          hint={(v) => `${v}s per request${v < 6 ? " - tight, slow targets may time out" : ""}`}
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
        <label className="set-card-label" style={{ marginTop: 12 }}>
          Max requests
          <input type="number" min={1} className="mono" value={opts.max_requests} onChange={(e) => setOpt("max_requests", Number(e.target.value))} />
        </label>
        <label className="set-card-label" style={{ marginTop: 4 }}>
          Max pages
          <input type="number" min={1} className="mono" value={opts.max_pages} onChange={(e) => setOpt("max_pages", Number(e.target.value))} />
        </label>
      </Card>
    </div>
  );
}

/* ---------- stealth & waf ---------- */

const STEALTH_ITEMS: Array<{ key: keyof ScanOptions; label: string; desc: string }> = [
  { key: "waf_evasion", label: "WAF evasion preset", desc: "master switch - enables the whole bundle below with sane values" },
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
          <Select value={opts.payload_encoding} onChange={(v) => setOpt("payload_encoding", v)}
            options={[
              { value: "", label: "none" },
              { value: "url", label: "url" },
              { value: "double_url", label: "double url" },
              { value: "case", label: "case" },
              { value: "comments", label: "comments" },
              { value: "unicode", label: "unicode" },
              { value: "hex", label: "hex" },
              { value: "all", label: "all (cycle)" },
            ]} />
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
  // browser-assisted session capture (Session 8b): for Google/SSO/OAuth logins
  const [capOpen, setCapOpen] = useState(false);
  const [capLoginUrl, setCapLoginUrl] = useState("");
  const [capStatus, setCapStatus] = useState<{ status: string; cookie_count: number; user_agent?: string } | null>(null);
  const [capBusy, setCapBusy] = useState(false);
  const [capUA, setCapUA] = useState(false);
  const [capErr, setCapErr] = useState("");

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

  // capture flow: open a real browser window, the operator completes the
  // Google/SSO login, "Use" harvests the session (memory-only - it never
  // reaches localStorage, per audit H-5)
  const pollRef = useRef<number | null>(null);
  const startPolling = () => {
    if (pollRef.current) window.clearInterval(pollRef.current);
    pollRef.current = window.setInterval(() => {
      api.captureStatus().then(setCapStatus).catch(() => setCapErr("scraper capture unavailable"));
    }, 2000);
  };
  const openCapture = async () => {
    setCapErr("");
    setCapBusy(true);
    // the capture flow is an entry point to authenticated testing, not a
    // sub-feature of it - enabling here avoids a chicken-and-egg dead end
    if (!opts.auth_enabled) setOpt("auth_enabled", true);
    try {
      const st = await api.captureStart(testTarget || lastTarget, capLoginUrl);
      setCapStatus(st);
      setCapOpen(true);
      startPolling();
    } catch (e: unknown) {
      setCapErr(e instanceof Error ? e.message : String(e));
    } finally {
      setCapBusy(false);
    }
  };
  const finishCapture = async () => {
    setCapErr("");
    try {
      const r = await api.captureFinish();
      if (pollRef.current) { window.clearInterval(pollRef.current); pollRef.current = null; }
      setCapStatus(r.status);
      setCapOpen(false);
      setOpt("auth_enabled", true);
      setOpt("auth_cookie", r.result.cookie_header);
      setOpt("auth_login_url", ""); // captured sessions are cookie sessions
      if (capUA && r.result.user_agent) setOpt("user_agent", r.result.user_agent);
      const savedNote = r.saved?.session_id ? " and saved encrypted for later runs" : "";
      setResult({ logged_in: true, notes: `captured ${r.result.cookie_names.length} cookies for ${r.result.host}${savedNote}` });
    } catch (e: unknown) {
      setCapErr(e instanceof Error ? e.message : String(e));
    }
  };
  const abortCapture = async () => {
    if (pollRef.current) { window.clearInterval(pollRef.current); pollRef.current = null; }
    try { await api.captureAbort(); } catch { /* window already gone */ }
    setCapOpen(false);
    setCapStatus(null);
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
              <form style={{ display: "contents" }} onSubmit={(e) => e.preventDefault()}>
                <input type="password" placeholder="session cookie from your authorized session" value={opts.auth_cookie}
                  onChange={(e) => setOpt("auth_cookie", e.target.value)} disabled={!opts.auth_enabled} />
              </form>
            </label>

            {/* browser-assisted capture (Session 8b): Google/SSO/OAuth logins */}
            <div className="panel" style={{ padding: "12px 14px", marginBottom: 12, background: "var(--glass-soft)" }}>
              <b style={{ fontSize: 13 }}>Browser login</b>
              <p className="muted small" style={{ margin: "4px 0 8px" }}>
                The site only offers Google sign-in or another SSO? Open a real browser window, log in
                yourself (2FA and all), and the console harvests the session. The scanner never automates
                the identity provider - and never carries the IdP's own cookies.
              </p>
              {capOpen ? (
                <div>
                  <p className="mono small" style={{ marginBottom: 6 }}>
                    <span className="dot-live small" style={{ marginRight: 6 }} />
                    browser open · <b>{capStatus?.cookie_count ?? 0}</b> cookies captured{capStatus?.user_agent ? " · UA seen" : ""}
                  </p>
                  <div className="pill-row" style={{ flexWrap: "wrap", gap: 8 }}>
                    <button className="btn-primary" disabled={capBusy} onClick={() => void finishCapture()}>
                      Use these cookies
                    </button>
                    <button className="btn-back" disabled={capBusy} onClick={() => void abortCapture()}>Cancel</button>
                  </div>
                </div>
              ) : (
                <div>
                  <div className="set-card-label" style={{ marginBottom: 8 }}>
                    Login page URL (defaults to the target itself)
                    <input type="text" placeholder="https://your-target.example/login" value={capLoginUrl}
                      onChange={(e) => setCapLoginUrl(e.target.value)} />
                  </div>
                  <button className="btn-curl" disabled={capBusy} onClick={() => void openCapture()}>
                    {capBusy ? "Opening…" : "Open login window"}
                  </button>
                </div>
              )}
              {capStatus?.status === "open" && capStatus.user_agent && (
                <label className="set-toggle" style={{ margin: "10px 0 0" }}>
                  <input type="checkbox" checked={capUA} onChange={(e) => setCapUA(e.target.checked)} />
                  Send the login browser's User-Agent with the scan (OAuth sessions are often UA-bound)
                </label>
              )}
              {capErr && <p className="mono small" style={{ color: "var(--crit)", margin: "8px 0 0" }}>{capErr}</p>}
              <p className="muted small" style={{ margin: "8px 0 0" }}>
                Session lives in memory only (audit H-5) - re-capture after a console restart. Cookies stay
                local; the scan never sends the IdP's own cookies.
              </p>
            </div>

            <label className="set-card-label">
              Second role's cookie (role B - optional, enables the multi-role A/B matrix)
              <form style={{ display: "contents" }} onSubmit={(e) => e.preventDefault()}>
                <input type="password" placeholder="session=…; a DIFFERENT role's cookie" value={opts.auth_cookie_b}
                  onChange={(e) => setOpt("auth_cookie_b", e.target.value)} disabled={!opts.auth_enabled} />
              </form>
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
              <input type="text" placeholder="https://your-target.example/login" value={opts.auth_login_url}
                onChange={(e) => setOpt("auth_login_url", e.target.value)} disabled={!opts.auth_enabled} />
            </label>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
              <label className="set-card-label">
                Username
                <input type="text" value={opts.auth_username} onChange={(e) => setOpt("auth_username", e.target.value)} disabled={!opts.auth_enabled} />
              </label>
              <label className="set-card-label">
                Password
                <form style={{ display: "contents" }} onSubmit={(e) => e.preventDefault()}>
                  <input type="password" value={opts.auth_password} onChange={(e) => setOpt("auth_password", e.target.value)} disabled={!opts.auth_enabled} />
                </form>
              </label>
            </div>
          </>
        )}
      </Card>

      <Card title="Verify - no scan needed">
        <label className="set-card-label">
          Target to test against
          <input type="text" placeholder="https://your-target.example" value={testTarget}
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
          Runs the scanner's own login logic against the target - what the button reports is
          exactly what a scan will experience. Credentials stay local; reports never include them.
        </p>
      </Card>
    </div>
  );
}

/* ---------- local AI (advisory only, off by default) ---------- */

// Model suggestions come only from the operator's own endpoint
// (GET /api/llm/models); ZERQON ships with no built-in model list.

// Ollama reports "name:latest" for an untagged pull, so the bare name and the
// ":latest" tag are the same model - never warn "not installed" about a pull
// that is right there.
function sameModel(a: string, b: string) {
  const norm = (s: string) => (s.endsWith(":latest") ? s.slice(0, -":latest".length) : s);
  return norm(a.trim()) === norm(b.trim());
}

// Chat tags and embedding tags share one endpoint but not one use: keep the
// embed models out of the chat list so a triage pass cannot be pointed at a
// model that only produces vectors.
function isEmbedModel(tag: string) {
  return /embed/i.test(tag);
}

// Clickable installed models under a field: one click fills the exact tag.
function ModelPicks(props: { models: string[]; value: string; onPick: (m: string) => void }) {
  if (props.models.length === 0) return null;
  return (
    <div className="pchips model-picks">
      {props.models.map((m) => (
        <button
          key={m}
          type="button"
          className={`pchip${sameModel(m, props.value) ? " on" : ""}`}
          title={`use ${m}`}
          onClick={() => props.onPick(m)}
        >
          {m.includes("/") ? m.slice(m.lastIndexOf("/") + 1) : m}
        </button>
      ))}
    </div>
  );
}

function LocalAITab() {
  const [cfg, setCfg] = useKept<LLMConfig | null>("settings.ai.cfg", null);
  const [path, setPath] = useState("");
  const [loadErr, setLoadErr] = useState("");
  const [saveMsg, setSaveMsg] = useState("");
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [test, setTest] = useState<LLMTestResult | null>(null);
  const [dirty, setDirty] = useKept("settings.ai.dirty", false);
  const dirtyRef = useRef(dirty);
  // Installed tags from GET /api/llm/models. null = not asked yet, [] = the
  // endpoint answered with nothing (or refused); both keep the datalist usable.
  const [installed, setInstalled] = useState<string[] | null>(null);
  const [modelsErr, setModelsErr] = useState("");

  const loadModels = useCallback(async () => {
    try {
      const r = await api.llmModels();
      setInstalled(r.models ?? []);
      setModelsErr("");
    } catch (e) {
      setInstalled([]);
      setModelsErr(String(e).replace(/^\d+: /, ""));
    }
  }, []);

  useEffect(() => {
    let alive = true;
    api.llmConfig()
      .then((r) => {
        if (!alive) return;
        if (!dirtyRef.current) setCfg(r.config); // unsaved edits win
        setPath(r.path);
        if (r.config.base_url.trim() && r.config.model.trim()) void loadModels();
      })
      .catch((e) => { if (alive) setLoadErr(String(e)); });
    return () => { alive = false; };
  }, [loadModels]);

  if (loadErr) {
    return (
      <div className="panel set-card">
        <h3>Local AI</h3>
        <p className="muted small">Could not load the configuration: {loadErr}</p>
      </div>
    );
  }
  if (!cfg) {
    return <div className="panel set-card"><h3>Local AI</h3><p className="muted small">Loading…</p></div>;
  }

  const patch = (p: Partial<LLMConfig>) => {
    setCfg({ ...cfg, ...p });
    setDirty(true);
    setSaveMsg("");
  };
  const patchFeature = (k: keyof LLMConfig["features"], v: boolean) => {
    patch({ features: { ...cfg.features, [k]: v } });
  };

  const save = async () => {
    setSaving(true);
    setSaveMsg("");
    try {
      const r = await api.saveLLM(cfg);
      setCfg(r.config);
      setPath(r.path);
      setDirty(false);
      setSaveMsg("saved");
      if (r.config.base_url.trim() && r.config.model.trim()) {
        void loadModels(); // the endpoint may have been edited in this same form
      } else {
        setInstalled(null);
        setModelsErr("");
      }
    } catch (e) {
      setSaveMsg(String(e));
    } finally {
      setSaving(false);
    }
  };

  const runTest = async () => {
    setTesting(true);
    setTest(null);
    try {
      const r = await api.llmTest({
        base_url: cfg.base_url,
        provider: cfg.provider,
        model: cfg.model,
        timeout_seconds: cfg.timeout_seconds,
      });
      setTest(r);
    } catch (e) {
      setTest({
        ok: false, endpoint: cfg.base_url, provider: cfg.provider, model: cfg.model,
        latency_ms: 0, error: String(e),
      });
    } finally {
      setTesting(false);
    }
  };

  const dot = !cfg.enabled ? "off" : test?.ok ? "ok" : "idle";
  const dotLabel = !cfg.enabled ? "off" : test?.ok ? "connected" : "not tested";
  const hasSetup = cfg.base_url.trim() !== "" && cfg.model.trim() !== "";

  // Everything the endpoint reports, split by what it can be used for.
  const installedChat = (installed ?? []).filter((m) => !isEmbedModel(m));
  const installedEmbed = (installed ?? []).filter(isEmbedModel);
  const missing = (tag?: string) =>
    cfg.provider === "ollama" && !!tag && (installed?.length ?? 0) > 0 &&
    !(installed ?? []).some((m) => sameModel(m, tag));

  return (
    <div className="set-grid">
      <Card title="Local model">
        <Switch
          label="Enable local AI"
          desc="Off by default. Advisory only - the engine still decides every verdict."
          checked={cfg.enabled}
          onChange={(v) => {
            if (v && !hasSetup) {
              setSaveMsg("Enter your own endpoint and model below, save, then enable local AI.");
              return;
            }
            patch({ enabled: v });
          }}
        />
        <div className="mono small" style={{ margin: "6px 0 14px" }}>
          <span
            style={{
              display: "inline-block", width: 8, height: 8, borderRadius: "50%", marginRight: 7,
              background: dot === "ok" ? "var(--ok, #3fb950)" : dot === "off" ? "var(--muted)" : "var(--warn, #d29922)",
            }}
          />
          {dotLabel}
        </div>
        {!hasSetup && (
          <p className="muted small" style={{ margin: "0 0 12px" }}>
            No LLM configured. ZERQON ships with no provider, endpoint, model, or API key -
            enter your own below, save, then enable local AI.
          </p>
        )}

        <label className="set-card-label">
          Endpoint (Ollama or OpenAI-compatible)
          <input type="text" placeholder="example: http://127.0.0.1:11434" value={cfg.base_url}
            onChange={(e) => patch({ base_url: e.target.value })} />
        </label>
        <label className="set-card-label">
          Provider
          <Select value={cfg.provider} onChange={(v) => patch({ provider: v })}
            options={[
              { value: "ollama", label: "Ollama (native API)" },
              { value: "openai", label: "OpenAI-compatible (/v1)" },
            ]} />
        </label>
        <label className="set-card-label">
          Model (triage and the other advisory passes)
          <input type="text" list="zerqon-llm-models" placeholder="tag from your endpoint" value={cfg.model}
            onChange={(e) => patch({ model: e.target.value })} />
        </label>
        <ModelPicks models={installedChat} value={cfg.model} onPick={(m) => patch({ model: m })} />
        {missing(cfg.model) && (
          <p className="muted small model-miss">Not in this endpoint's model list yet - pull it, or Test connection to confirm the tag.</p>
        )}

        <label className="set-card-label">
          Deep review model (manual, batch only)
          <input type="text" list="zerqon-llm-models" placeholder="optional - uses main model if empty" value={cfg.deep_review_model ?? ""}
            onChange={(e) => patch({ deep_review_model: e.target.value })} />
        </label>
        <ModelPicks models={installedChat} value={cfg.deep_review_model ?? ""} onPick={(m) => patch({ deep_review_model: m })} />
        {missing(cfg.deep_review_model) && (
          <p className="muted small model-miss">Not in this endpoint's model list yet - pull it, or Test connection to confirm the tag.</p>
        )}

        <label className="set-card-label">
          Embedding model (semantic page index)
          <input type="text" list="zerqon-llm-embed" placeholder="embedding model tag" value={cfg.embed_model ?? ""}
            onChange={(e) => patch({ embed_model: e.target.value })} />
        </label>
        <ModelPicks models={installedEmbed} value={cfg.embed_model ?? ""} onPick={(m) => patch({ embed_model: m })} />
        {missing(cfg.embed_model) && (
          <p className="muted small model-miss">Not in this endpoint's model list yet - pull it, or Test connection to confirm the tag.</p>
        )}

        <datalist id="zerqon-llm-models">
          {installedChat.map((m) => <option key={m} value={m} />)}
        </datalist>
        <datalist id="zerqon-llm-embed">
          {installedEmbed.map((m) => <option key={m} value={m} />)}
        </datalist>

        <p className="muted small">
          {!hasSetup
            ? "Enter and save your own endpoint and model to list the models installed on it."
            : modelsErr
              ? `Could not list the models installed on this endpoint (${modelsErr}). Start it, or type a tag anyway - Test connection verifies it.`
              : installed === null
                ? (dirty ? "Save to list the models installed on this endpoint." : "Reading the models installed on this endpoint…")
                : `${installed.length} model${installed.length === 1 ? "" : "s"} installed on ${cfg.base_url}. Click one to use it, or type any tag.`}
        </p>
        <p className="muted small">
          Hosted providers with an API key (OpenAI, Claude, DeepSeek, NVIDIA NIM, ...) live on the{" "}
          <b>LLM</b> screen: pick a provider, paste your key, Test, and star the profile. That chain also
          serves these advisory passes and the chat screen.
        </p>
        <p className="muted small">
          Use tags installed on your own endpoint. Smaller models are faster for triage; a larger
          deep-review model is optional and falls back to the main model when left blank.
        </p>
      </Card>

      <Card title="What it may do">
        <Switch
          label="Finding triage"
          desc="Review stored evidence and suggest likely real / likely false positive. Never changes the verdict."
          checked={cfg.features.triage}
          onChange={(v) => patchFeature("triage", v)}
          dimmed={!cfg.enabled}
        />
        <Switch
          label="Scraper annotations"
          desc="Label page digests, JS bundles and API paths in a scrape, with an interest score."
          checked={cfg.features.scraper}
          onChange={(v) => patchFeature("scraper", v)}
          dimmed={!cfg.enabled}
        />
        <Switch
          label="Semantic page index"
          desc="Embed scraped pages so you can search a large dump by meaning (requires the embedding model above)."
          checked={cfg.features.embeddings}
          onChange={(v) => patchFeature("embeddings", v)}
          dimmed={!cfg.enabled}
        />
        <Switch
          label="Report narrative"
          desc="A labelled summary section for verified evidence. Phase 3."
          checked={cfg.features.report}
          onChange={(v) => patchFeature("report", v)}
          dimmed={!cfg.enabled}
        />
        <Switch
          label="Next-step plan"
          desc="Post-scan suggestions for what to test next. Phase 4."
          checked={cfg.features.plan}
          onChange={(v) => patchFeature("plan", v)}
          dimmed={!cfg.enabled}
        />
        <Switch
          label="Payload suggestions (drafts only)"
          desc="Draft one request per finding for review in the Repeater. Drafts are never sent automatically - you press Send."
          checked={cfg.features.payloads}
          onChange={(v) => patchFeature("payloads", v)}
          dimmed={!cfg.enabled}
        />
        <Switch
          label="Agent (sends real requests)"
          desc="The model directs an exploration loop over a scan or a scrape. Off by default. GET-only unless you also enable write methods. Every probe is logged and stoppable."
          checked={cfg.features.agent}
          onChange={(v) => patchFeature("agent", v)}
          dimmed={!cfg.enabled}
        />
        <p className="muted small">
          Triage, scraper, report, plan, payload and semantic features are purely advisory - the model
          never sends a request. The agent is the only pass that does, and only after you press Start.
          Nothing the model produces can edit a verdict, severity or confidence.
        </p>
      </Card>

      <Card title="Limits & privacy">
        <label className="set-card-label">
          Timeout per finding (seconds)
          <input type="number" min={5} max={300} value={cfg.timeout_seconds}
            onChange={(e) => patch({ timeout_seconds: Number(e.target.value) })} />
        </label>
        <label className="set-card-label">
          Max reply tokens
          <input type="number" min={128} max={2048} value={cfg.max_tokens}
            onChange={(e) => patch({ max_tokens: Number(e.target.value) })} />
        </label>
        <label className="set-card-label">
          Token budget per scan
          <input type="number" min={0} step={1000} value={cfg.budget_tokens_per_scan}
            onChange={(e) => patch({ budget_tokens_per_scan: Number(e.target.value) })} />
        </label>
        <Switch
          label="Redact secrets and PII"
          desc="Strip cookies, auth headers, tokens, emails and phone numbers before inference."
          checked={cfg.redact}
          onChange={(v) => patch({ redact: v })}
        />
        <Switch
          label="Allow a non-loopback endpoint"
          desc="Off means only 127.0.0.1 / localhost / ::1 is accepted."
          checked={cfg.allow_remote}
          onChange={(v) => patch({ allow_remote: v })}
        />
        {cfg.allow_remote && (
          <p className="muted small" style={{ color: "var(--warn, #d29922)" }}>
            With this on, evidence can leave this machine. Keep it off unless you control the endpoint.
          </p>
        )}
      </Card>

      <Card title="Connection">
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
          <button className="btn-primary" disabled={testing || !hasSetup}
            onClick={() => void runTest()}>
            {testing ? "testing…" : "Test connection"}
          </button>
          <button className="btn-back" disabled={saving || !dirty} onClick={() => void save()}>
            {saving ? "saving…" : "Save changes"}
          </button>
        </div>

        {test && (
          <div className={`auth-result ${test.ok ? "ok" : "err"}`}>
            <b>{test.ok ? "✓ endpoint ready" : "✗ not ready"}</b>
            <p className="muted small">
              {test.endpoint} · {test.model} · {test.latency_ms} ms
              {test.error ? ` · ${test.error}` : ""}
            </p>
            {test.models && test.models.length > 0 && (
              <p className="mono small">installed: {test.models.join(", ")}</p>
            )}
          </div>
        )}
        {saveMsg && <p className="muted small" style={{ marginTop: 8 }}>{saveMsg}</p>}

        <p className="muted small" style={{ marginTop: 10 }}>
          Stored server-side at <span className="mono">{path || "%APPDATA%\\zerqon\\llm.json"}</span> so the
          CLI and console share one setting. Nothing is sent until a scan or a button asks for analysis.
          ZERQON ships with no provider, endpoint, model or API key configured; use your own.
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
          <Select value={opts.captcha_action} onChange={(v) => setOpt("captcha_action", v)}
            options={[
              { value: "skip", label: "skip (flag & continue)" },
              { value: "pause", label: "pause & retry" },
              { value: "abort", label: "abort scan" },
            ]} />
        </label>
        <p className="muted small">The scanner never solves CAPTCHAs - it reacts to them honestly.</p>
      </Card>
      <Card title="Completion webhook">
        <label className="set-card-label">
          Webhook URL (fired when a scan finishes)
          <input type="text" placeholder="https://discord.com/api/webhooks/… or your endpoint" value={opts.notify_webhook} onChange={(e) => setOpt("notify_webhook", e.target.value)} />
        </label>
        <label className="set-card-label">
          Payload style
          <Select value={opts.notify_kind} onChange={(v) => setOpt("notify_kind", v)}
            options={[
              { value: "generic", label: "generic JSON" },
              { value: "discord", label: "Discord" },
              { value: "slack", label: "Slack" },
            ]} />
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
