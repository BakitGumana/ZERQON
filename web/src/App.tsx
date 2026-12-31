import { useEffect, useRef, useState } from "react";
import { Help, Tabs } from "./components/frame";
import { ConfirmHost, confirmDelete } from "./components/confirm";
import { useKept } from "./hooks/useKept";
import { api, authedURL, defaultScanOptions, MISSIONS, type Finding, type ModuleInfo, type NextStepPlan, type Note, type PayloadDraft, type Scan, type ScanOptions, type Stats, type SuppressedCandidate, type TemplateT, type Workspace } from "./api";
import { LiveScan, useScans } from "./live";
import Landing from "./landing";
import { Sidebar, type ScreenKey } from "./components/sidebar";
import { useSidebar } from "./components/nav/sidebar-provider";
import { Icon } from "./components/nav/icons";
import { GO_SHORTCUTS } from "./navigation/sidebar";
import { initTheme } from "./theme";
import { ShortcutsModal } from "./components/shortcuts";
import { DashboardScreen } from "./screens/dashboard";
import { TargetScreen } from "./screens/target";
import { ReconScreen } from "./screens/recon";
import { BrainScreen } from "./screens/brain";
import { ExtractedScreen } from "./screens/extracted";
import { ReasoningScreen } from "./screens/reasoning";
import { CompareScreen } from "./screens/compare";
import { SettingsScreen } from "./screens/settings";
import { ScraperScreen } from "./screens/scraper";
import { HammerScreen } from "./screens/hammer";
import { RepeaterScreen } from "./screens/repeater";
import { HistoryScreen } from "./screens/history";
import { AIScreen } from "./screens/ai";
import { AutonomousScreen } from "./screens/autonomous";
import { AgentsScreen } from "./screens/agents";
import { ApprovalsScreen, InterceptRulesScreen } from "./screens/interception";
import { TrafficScreen } from "./screens/traffic";
import { BrowserScreen } from "./screens/browser";
import { LLMScreen } from "./screens/llm";
import { LabScreen } from "./screens/lab";
import { ModelStreamScreen } from "./screens/modelstream";
import { LogsScreen } from "./screens/logs";
import { AgentRegistryScreen } from "./screens/agentregistry";
import { GraphScreen } from "./screens/graph";
import { SurfaceScreen } from "./screens/surface";
import { ChatScreen } from "./screens/chat";
import { WorkspacesScreen } from "./screens/workspaces";
import { ExportScreen } from "./screens/export";
import { Toasts, showToast, useErrorToast } from "./components/toast";
import { Palette } from "./components/palette";
import { Redacted } from "./components/redacted";
import { Select } from "./components/select";
import { ScanTrust } from "./components/scantrust";
import { ExportDropdown } from "./components/exportdropdown";

const SEV_CHIP: Record<string, string> = {
  critical: "crit", high: "high", medium: "med", low: "low", info: "info",
};

function SevChip({ sev }: { sev: string }) {
  return <span className={`chip ${SEV_CHIP[sev] ?? "info"}`}>{sev.toUpperCase()}</span>;
}

const VERDICT_HELP: Record<string, string> = {
  vulnerable: "verified: the evidence reproduced and the confidence cleared the vulnerable bar",
  suspected: "strong signal, but manual confirmation is advised before acting",
  filtered: "a WAF or filter interacted with the probe - the response is not evidence of absence",
  inconclusive: "the server's behavior was too unstable or the evidence did not reproduce",
};

function VerdictBadge({ v }: { v: string }) {
  return <span className={`badge ${v}`} title={VERDICT_HELP[v] ?? v}>{v}</span>;
}

// SevCounts renders the per-row severity chips used in the scans table.
export function SevCounts({ counts }: { counts?: Record<string, number> }) {
  const order: Array<[string, string]> = [
    ["critical", "C"], ["high", "H"], ["medium", "M"], ["low", "L"],
  ];
  if (!counts || order.every(([s]) => !counts[s])) return <span className="muted small">-</span>;
  return (
    <div className="sev-counts">
      {order.map(([s, letter]) =>
        counts[s] ? (
          <span
            key={s}
            className={`chip ${SEV_CHIP[s]}`}
            title={`${counts[s]} ${s} finding${counts[s] === 1 ? "" : "s"}`}
            aria-label={`${counts[s]} ${s}`}
          >
            <b>{letter}</b>{counts[s]}
          </span>
        ) : null,
      )}
    </div>
  );
}

// StatusRing mirrors the mockup's conic-gradient progress ring.
export function StatusRing({ scan }: { scan: Scan }) {
  if (scan.status === "completed") return <div className="ring done" title="completed" />;
  if (scan.status === "failed") return <div className="ring failed" title="failed" />;
  if (scan.status === "cancelled") return <div className="ring cancelled" title="cancelled" />;
  return <div className="ring" title="running" />;
}

function fmtDuration(sec: number): string {
  if (!sec) return "-";
  const m = Math.floor(sec / 60);
  const s = Math.round(sec % 60);
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

// copyAsCurl copies the REAL proof: the probe URL from the request
// evidence (which carries the payload that actually worked).
async function copyAsCurl(f: Finding) {
  const reqEv = (f.evidence ?? []).find((e) => e.kind === "request");
  let url = f.asset || "";
  if (reqEv) {
    const m = reqEv.content.match(/GET (\S+) HTTP/);
    if (m) url = m[1];
  }
  const curl = `curl -sS -i '${url}'`;
  try {
    await navigator.clipboard.writeText(curl);
    return true;
  } catch {
    return false;
  }
}

const TAB_ORDER = ["reasoning", "attack", "request", "response", "diff", "confidence", "timeline", "note"] as const;

// requestFromFinding pre-fills the Repeater from a finding's request
// evidence: "METHOD <url> HTTP/1.1" + header lines.
function requestFromFinding(f: Finding): { method: string; url: string; headers: Array<[string, string]>; body: string } {
  const reqEv = (f.evidence ?? []).find((e) => e.kind === "request");
  let method = "GET";
  let url = f.asset || "";
  const headers: Array<[string, string]> = [];
  if (reqEv) {
    const lines = reqEv.content.split("\n");
    const m = lines[0]?.match(/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)\s+HTTP/);
    if (m) { method = m[1]; url = m[2]; }
    for (const line of lines.slice(1)) {
      const i = line.indexOf(":");
      if (i > 0 && !/^(User-Agent|timeouts)/i.test(line.trim())) {
        headers.push([line.slice(0, i).trim(), line.slice(i + 1).trim()]);
      }
    }
  }
  return { method, url, headers, body: "" };
}

// OnboardingCard: a dismissible first-run guide on the Dashboard that
// ticks itself off as the operator actually does each step.
function OnboardingCard(props: { done: Record<string, boolean>; onDismiss: () => void }) {
  const steps: Array<[string, string, string]> = [
    ["started", "Run your first scan", "Scan tab → enter a target → GO"],
    ["openedFindings", "Review the findings", "open a scan from History or follow a live scan"],
    ["triaged", "Triage one finding", "confirm it or mark it false positive - the scanner remembers"],
    ["exported", "Export a report", "Markdown/HTML/JSON from the findings header"],
  ];
  const allDone = steps.every(([key]) => props.done[key]);
  return (
    <div className="panel onboarding">
      <div className="panel-head">
        <b>{allDone ? "You're set - every guide step completed." : "Getting started"}</b>
        <button className="b" onClick={props.onDismiss}>dismiss</button>
      </div>
      <ul className="echain" style={{ marginTop: 10 }}>
        {steps.map(([key, label, hint]) => {
          const done = props.done[key];
          return (
            <li key={key}>
              {done ? "✓ " : "○ "}{label}
              {!done && <span className="muted small"> - {hint}</span>}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

// TemplatesScreen lists loaded user YAML templates and any load errors.
function TemplatesScreen() {
  const [data, setData] = useState<{ templates: TemplateT[]; errors: string[] } | null>(null);

  useEffect(() => {
    fetch(authedURL("/api/templates"))
      .then((r) => {
        if (!r.ok) throw new Error(`api ${r.status}`);
        return r.json();
      })
      .then(setData)
      .catch(() => setData({ templates: [], errors: [] }));
  }, []);

  if (!data) return <p className="muted">loading templates…</p>;
  const errors = data.errors ?? [];

  return (
    <>
      <header className="scr-head">
        <h2>Templates</h2>
        <Help about="Templates">
            Drop <span className="mono">*.yaml</span> files into{" "}
            <span className="mono">templates/</span> next to zerqon.exe (or{" "}
            <span className="mono">%APPDATA%\zerqon\templates</span>) - they run
            as regular scan modules. {data.templates.length} loaded.
          </Help>
      </header>
      {data.templates.length === 0 && errors.length === 0 && (
        <div className="panel soon">
          <p><b>No user templates loaded.</b></p>
          <p className="muted">The built-in modules cover recon and vulnerability checks; templates add your own path/match checks without code.</p>
        </div>
      )}
      <div className="mgrid">
        {data.templates.map((t) => (
          <div key={t.id} className={`mcard ${t.category === "recon" ? "recon" : "vuln"}`}>
            <div className="row1">
              <span className="mono name">{t.name}</span>
              <span className="chip info">{t.mode || "safe"}</span>
            </div>
            <p className="muted small">{t.description || t.id}</p>
            <div className="mchecks mono small muted">
              {(t.paths ?? []).length} path{(t.paths ?? []).length === 1 ? "" : "s"} · {t.severity || "medium"}
            </div>
          </div>
        ))}
      </div>
      {errors.length > 0 && (
        <>
          <h2 className="sect">Load errors</h2>
          <div className="panel err mono">
            {errors.map((e, i) => <div key={i}>{e}</div>)}
          </div>
        </>
      )}
    </>
  );
}

// ModulesScreen lists every module as a card; clicking opens a centered
// modal with the full metadata (checks, how, where, probes, FP guards).
function ModulesScreen() {  const [mods, setMods] = useState<ModuleInfo[]>([]);
  const [open, setOpen] = useState<ModuleInfo | null>(null);

  useEffect(() => {
    api.modules().then(setMods).catch(() => setMods([]));
  }, []);

  // Esc closes the modal
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const [tab, setTab] = useKept<"all" | "recon" | "vuln">("modules.tab", "all");
  const [q, setQ] = useKept("modules.q", "");
  const found = mods.filter((m) => `${m.name} ${m.summary} ${m.min_mode}`.toLowerCase().includes(q.trim().toLowerCase()));
  const recon = found.filter((m) => m.category === "recon");
  const vuln = found.filter((m) => m.category === "vuln");
  const shown = { all: found, recon, vuln }[tab];

  const card = (m: ModuleInfo) => (
    <div key={m.name} className={`mcard ${m.category}`} role="button" tabIndex={0} onClick={() => setOpen(m)}
      onKeyDown={(e) => { if (e.key === "Enter") setOpen(m); }}>
      <div className="row1">
        <span className="mono name">{m.name}</span>
        <span className="chip info">{m.min_mode}</span>
      </div>
      <p className="muted small">{m.summary}</p>
      <div className="mchecks mono small muted">{m.checks.length} {m.checks.length === 1 ? "check" : "checks"}</div>
    </div>
  );

  return (
    <>
      <header className="scr-head">
        <h2>Modules</h2>
        <Help about="Modules">
            {mods.length} built-in checks in two groups. Click a card to see what it checks,
            how it runs, and its false-positive guards.
          </Help>
      </header>
      <div className="scr-filter">
        <Tabs label="Module group" active={tab} onPick={setTab}
          tabs={[{ key: "all", label: "All", count: found.length }, { key: "recon", label: "Recon", count: recon.length }, { key: "vuln", label: "Vulnerability", count: vuln.length }]} />
        <input type="search" aria-label="Search modules" placeholder="Search modules" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      <div className="mgrid">{shown.map(card)}</div>
      {mods.length > 0 && shown.length === 0 && <p className="muted">No module matches.</p>}

      {open && (
        <div className="modal-back" onClick={() => setOpen(null)}>
          <div className="modal panel" onClick={(e) => e.stopPropagation()}>
            <div className="modal-head">
              <div className="row1">
                <span className="mono name">{open.name}</span>
                <span className="chip info">{open.category}</span>
                <span className="chip info">min mode: {open.min_mode}</span>
              </div>
              <p>{open.summary}</p>
            </div>
            <div className="modal-body">
              <div className="msec"><h4>What it checks</h4><ul>{open.checks.map((c) => <li key={c}>{c}</li>)}</ul></div>
              <div className="msec"><h4>How it runs</h4><p className="muted">{open.how}</p></div>
              <div className="msec"><h4>Where it scans</h4><p className="muted">{open.where}</p></div>
              <div className="msec"><h4>Example probes</h4><ul className="mono small">{open.probes.map((p) => <li key={p}>{p}</li>)}</ul></div>
              <div className="msec"><h4>False-positive guards</h4><ul>{open.fp_guards.map((g) => <li key={g}>{g}</li>)}</ul></div>
            </div>
            <div className="modal-foot">
              <button className="b" onClick={() => setOpen(null)}>Close</button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

// EvidenceDrawer is the right-hand evidence panel: tabs, copy-as-cURL,
// triage footer with keyboard hints, and the hunter's notebook (Session 3c):
// per-finding notes that flow into reports and bounty exports.
function EvidenceDrawer({
  finding,
  onTriage,
  onClose,
  onSendToRepeater,
  onSuggestPayload,
  onAskChat,
  notes,
  onAddNote,
}: {
  finding: Finding;
  onTriage: (fingerprint: string, status: string) => void;
  onClose: () => void;
  onSendToRepeater: (f: Finding) => void;
  onSuggestPayload: (f: Finding) => void;
  onAskChat?: (f: Finding) => void;
  notes?: Note[];
  onAddNote?: (body: string) => void;
}) {
  const [tab, setTab] = useState<string>("reasoning");
  const [copied, setCopied] = useState(false);
  const asideRef = useRef<HTMLElement>(null);
  // Focus moves into the panel, and back to the row it came from on close.
  useEffect(() => {
    const from = document.activeElement as HTMLElement | null;
    asideRef.current?.focus({ preventScroll: true });
    return () => from?.focus({ preventScroll: true });
  }, []);
  const [noteDraft, setNoteDraft] = useKept(`note.${finding.id}`, "");

  const evidence = finding.evidence ?? [];
  const evFor = (kind: string) => evidence.filter((e) => e.kind === kind);
  const has = (kind: string) => evFor(kind).length > 0;

  // keyboard: C copy, F false-positive, Enter confirm, I ignore, Esc close
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // never hijack typing (e.g. the findings filter box) or browser shortcuts
      const t = e.target as HTMLElement | null;
      if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable)) return;
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      // Enter on a focused button or row belongs to that control
      if (e.key === "Enter" && t?.closest("button, a, summary, tr, [role=button]")) return;
      if (e.key === "Escape") onClose();
      else if (e.key.toLowerCase() === "c") void copyAsCurl(finding).then(() => setCopied(true));
      else if (e.key.toLowerCase() === "f") onTriage(finding.fingerprint, "false_positive");
      else if (e.key.toLowerCase() === "i") onTriage(finding.fingerprint, "ignored");
      else if (e.key === "Enter") onTriage(finding.fingerprint, "confirmed");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [finding, onTriage, onClose]);

  const evTabs = TAB_ORDER.filter(has);
  // the AI analyst tab appears only when an advisory annotation exists
  const tabs: string[] = finding.analysis ? [...evTabs, "analyst"] : [...evTabs];
  // a finding with reasoning evidence opens on Story by default
  const effectiveTab = tabs.includes(tab) ? tab : tabs[0] ?? "request";

  return (
    <aside className="drawer" ref={asideRef} tabIndex={-1} role="dialog" aria-label={`Finding: ${finding.title}`}>
      <div className="drawer-head">
        <button type="button" className="btn-icon drawer-close" aria-label="Close" title="Close (Esc)" onClick={onClose}>✕</button>
        <div className="row1">
          <SevChip sev={finding.severity} />
          <VerdictBadge v={finding.verdict} />
          {finding.triage_status && (
            <span className={`chip triage ${finding.triage_status}`}>
              {finding.triage_status.replace("_", " ")}
            </span>
          )}
          <span className="mono muted small">{finding.cwe || finding.cve || ""}</span>
        </div>
        <h3>{finding.title}</h3>
        <div className="meta">{finding.module} · confidence {Math.round(finding.confidence * 100)}% · {finding.asset}</div>
      </div>
      <div className="drawer-body">
        <p className="desc">{finding.description}</p>
        {finding.remediation && (
          <div className="remed"><b>Fix:</b> {finding.remediation}</div>
        )}
        {onAddNote && (
          <div className="notebox">
            {notes && notes.length > 0 && (
              <div className="notes-list">
                {notes.map((n) => (
                  <div key={n.id} className="note-row mono small">✎ {n.body}</div>
                ))}
              </div>
            )}
            <div className="note-add">
              <input
                type="text"
                aria-label="Add a note on this finding"
                placeholder="hunter's note on this finding (flows into reports + bounty)…"
                value={noteDraft}
                onChange={(e) => setNoteDraft(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && noteDraft.trim()) {
                    onAddNote(noteDraft);
                    setNoteDraft("");
                  }
                }}
              />
              <button
                type="button"
                className="b"
                onClick={() => {
                  if (noteDraft.trim()) {
                    onAddNote(noteDraft);
                    setNoteDraft("");
                  }
                }}
              >
                Note
              </button>
            </div>
          </div>
        )}
        {tabs.length > 0 ? (
          <>
            <div className="tabs" role="tablist" aria-label="Evidence sections">
              {tabs.map((t) => (
                <button
                  key={t}
                  type="button"
                  role="tab"
                  aria-selected={effectiveTab === t}
                  className={`tab ${effectiveTab === t ? "active" : ""}`}
                  onClick={() => setTab(t)}
                >
                  {t === "note" ? "Notes" : t === "reasoning" ? "Story" : t === "attack" ? "Attack path" : t === "confidence" ? "Confidence" : t === "analyst" ? "AI analyst" : t[0].toUpperCase() + t.slice(1)}
                </button>
              ))}
            </div>
            {tabs.map((t) =>
              effectiveTab === t ? (
                <div key={t} className="tabpane active" role="tabpanel">
                  {t === "reasoning" && (
                    <ul className="echain">
                      {evFor("reasoning").map((e, i) => (
                        <li key={i}><Redacted text={e.content} /></li>
                      ))}
                    </ul>
                  )}
                  {t === "attack" && (
                    <div className="attack-wrap">
                      <div className="ribbon">⚠ Authorised testing only - steps derived from your own scan evidence; the defender's priority closes every path.</div>
                      <ul className="echain attack">
                        {(evFor("attack")[0]?.content ?? "").split("\n").filter(Boolean).map((step, i) => (
                          <li key={i}><Redacted text={step} /></li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {t === "confidence" && (
                    <pre className="evpre">{evFor("confidence").map((e) => e.content).join("\n\n")}</pre>
                  )}
                  {t === "analyst" && finding.analysis && (
                    <div className="analyst-pane">
                      <div className="ribbon">✦ Advisory output from a local model ({finding.analysis.model}, prompt v{finding.analysis.prompt_version}{finding.analysis.pass === "deep" ? ", deep review" : ""}). The engine's verdict above is unchanged.</div>
                      <p style={{ margin: "12px 0 8px" }}>
                        <b>{finding.analysis.assessment.replace("_", " ")}</b>
                        <span className="muted small"> · priority {finding.analysis.priority}/5 · model confidence {Math.round(finding.analysis.confidence * 100)}%</span>
                      </p>
                      <p className="desc">{finding.analysis.why}</p>
                      {(finding.analysis.next_checks ?? []).length > 0 && (
                        <>
                          <div className="muted small" style={{ marginTop: 12 }}><b>Suggested manual checks</b></div>
                          <ul className="echain">
                            {(finding.analysis.next_checks ?? []).map((c, i) => <li key={i}>{c}</li>)}
                          </ul>
                        </>
                      )}
                      {finding.analysis.report_note && (
                        <p className="muted small" style={{ marginTop: 12 }}>Report note: {finding.analysis.report_note}</p>
                      )}
                    </div>
                  )}
                  {t !== "reasoning" && t !== "attack" && t !== "confidence" && t !== "analyst" && evFor(t).map((e, i) => (
                    <pre key={i} className={`evpre ${t === "diff" ? "diffpre" : ""}`}>
                      {t === "diff"
                        ? e.content.split("\n").map((line, j) => (
                            <div
                              key={j}
                              className={line.startsWith("+") ? "add" : line.startsWith("-") ? "del" : ""}
                            >
                              <Redacted text={line || " "} />
                            </div>
                          ))
                        : <Redacted text={e.content} />}
                    </pre>
                  ))}
                  {t === "request" && (
                    <div className="row-actions">
                      <button
                        type="button"
                        className="b"
                        onClick={() => void copyAsCurl(finding).then(() => setCopied(true))}
                      >
                        {copied ? "Copied ✓" : "Copy as cURL"}
                      </button>
                    </div>
                  )}
                </div>
              ) : null,
            )}
          </>
        ) : (
          <p className="empty-note">No evidence was captured for this finding.</p>
        )}
      </div>
      <div className="drawer-foot">
        <button type="button" className="btn-tri" title="open this request in the Repeater workbench" onClick={() => onSendToRepeater(finding)}>⇥ Repeater</button>
        <button type="button" className="btn-tri" title="ask the local model to draft one test request (draft only - nothing is sent)" onClick={() => onSuggestPayload(finding)}>✦ Payload</button>
        {onAskChat && (
          <button type="button" className="btn-tri" title="open a chat session about this finding - grounded in this workspace's scans" onClick={() => onAskChat(finding)}>Chat</button>
        )}
        <button type="button" className={`btn-tri confirm ${finding.triage_status === "confirmed" ? "on" : ""}`} onClick={() => onTriage(finding.fingerprint, "confirmed")}>Confirm</button>
        <button type="button" className={`btn-tri fp ${finding.triage_status === "false_positive" ? "on" : ""}`} onClick={() => onTriage(finding.fingerprint, "false_positive")}>FP</button>
        <button type="button" className={`btn-tri ignore ${finding.triage_status === "ignored" ? "on" : ""}`} onClick={() => onTriage(finding.fingerprint, "ignored")}>Ignore</button>
        <span className="kbd-hints">
          <kbd>Enter</kbd><kbd>F</kbd><kbd>I</kbd><kbd>C</kbd><kbd>Esc</kbd>
        </span>
      </div>
    </aside>
  );
}

// Operator preference: open on the dashboard instead of the landing page. The
// sidebar logo still leads back to the landing, where it can be switched off.
const SKIP_LANDING_KEY = "zerqon.skiplanding";
function readSkipLanding(): boolean {
  try { return localStorage.getItem(SKIP_LANDING_KEY) === "1"; } catch { return false; }
}

export default function App() {
  const [screen, setScreen] = useState<ScreenKey>(() => (readSkipLanding() ? "dashboard" : "landing"));
  const [skipLanding, setSkipLanding] = useState(readSkipLanding);
  const [navOpen, setNavOpen] = useState(false); // mobile off-canvas rail
  const { collapsed: rail, toggle: toggleRail } = useSidebar(); // desktop icon rail
  const [refresh, setRefresh] = useState(0);
  const scans = useScans(refresh);
  const [stats, setStats] = useState<Stats | null>(null);

  // theme (G5): stored choice + live "system" tracking, before first paint
  // of the palette matters
  useEffect(() => {
    initTheme();
  }, []);

  // chat seed (G4): "Ask AI" on a finding creates a session scoped to it -
  // titled after the finding, bound to the scan's workspace, with the
  // opening question pre-sent
  const [chatSeed, setChatSeed] = useState<{ title: string; workspaceId: string; message: string } | null>(null);

  useEffect(() => {
    api.stats().then(setStats).catch(() => setStats(null));
  }, [refresh]);

  // ---- workspaces (Session 3a): scans + impact economics are per
  // workspace; the active one is remembered across restarts ----
  const [workspaces, setWorkspaces] = useState<Workspace[]>([]);
  const [activeWs, setActiveWs] = useState<string>(() => {
    try { return localStorage.getItem("zerqon.workspace") || ""; } catch { return ""; }
  });
  useEffect(() => {
    api.listWorkspaces().then((ws) => {
      setWorkspaces(ws);
      setActiveWs((cur) => (cur && ws.some((w) => w.id === cur) ? cur : ws[0]?.id ?? ""));
    }).catch(() => setWorkspaces([]));
  }, [refresh]);
  const pickWorkspace = (id: string) => {
    setActiveWs(id);
    try { localStorage.setItem("zerqon.workspace", id); } catch { /* ignore */ }
    setRefresh((n) => n + 1);
  };

  // notebook (Session 3c): notes for the open scan (loaded in openScanById)
  const [scanNotes, setScanNotes] = useState<Note[]>([]);
  const loadNotes = async (scanId: string) => {
    try { setScanNotes(await api.scanNotes(scanId)); } catch { setScanNotes([]); }
  };

  // scan form - the brain MISSION is the user-facing choice now; the
  // aggression ladder is internal (resolved server-side from the mission)
  const [target, setTarget] = useState("");
  const [mission, setMission] = useState("analyst");
  const [error, setError] = useState("");
  useErrorToast(error);
  const [runningId, setRunningId] = useState("");
  const [liveTarget, setLiveTarget] = useState("");
  const [liveMode, setLiveMode] = useState("safe");
  const [guard, setGuard] = useState(false); // "scan already running" modal
  const [queueDepth, setQueueDepth] = useState(0); // scan queue (Session 4)

  // per-scan tuning + stealth options (Settings screen), persisted locally.
  // Credentials are NOT persisted: they live in memory only and must be
  // re-entered per scan (audit H-5 - plaintext credentials in localStorage
  // were readable by any local process or browser extension).
  const [opts, setOpts] = useState<ScanOptions>(() => {
    try {
      const raw = localStorage.getItem("zerqon.scanopts");
      if (raw) {
        const parsed = JSON.parse(raw);
        return { ...defaultScanOptions, ...parsed, auth_cookie: "", auth_password: "" };
      }
    } catch { /* fall through to defaults */ }
    return defaultScanOptions;
  });
  const setOpt = <K extends keyof ScanOptions>(k: K, v: ScanOptions[K]) => {
    setOpts((prev) => {
      const next = { ...prev, [k]: v };
      // strip credentials before persisting: memory-only per audit H-5
      const safe = { ...next, auth_cookie: "", auth_password: "" };
      try { localStorage.setItem("zerqon.scanopts", JSON.stringify(safe)); } catch { /* ignore */ }
      return next;
    });
  };

  // selected scan detail
  const [openScan, setOpenScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [selected, setSelected] = useState<Finding | null>(null);
  // next-step planner (phase 4): generated on the AI analyst screen, shown here
  const [plan, setPlan] = useState<NextStepPlan | null>(null);
  // payload drafts (phase 5): review modal holds the draft; nothing is sent
  const [payloadDraft, setPayloadDraft] = useState<PayloadDraft | null>(null);
  // v4 A2 (H-06): the tool never hides a finding - suppressed candidates
  // from the verify pipeline are reviewable right here on the scan.
  const [suppressed, setSuppressed] = useState<SuppressedCandidate[]>([]);
  const [suppressedOpen, setSuppressedOpen] = useState(false);

  // findings table filters, sorting, bulk triage
  const [fSev, setFSev] = useState("");
  const [fMod, setFMod] = useState("");
  const [fText, setFText] = useState("");
  const [sortKey, setSortKey] = useState<"severity" | "confidence" | "title" | "module" | "ai">("severity");
  const [sortDir, setSortDir] = useState<1 | -1>(-1);
  const [bulkSel, setBulkSel] = useState<Record<string, boolean>>({});
  const bulkFingerprints = () => {
    const ids = Object.keys(bulkSel).filter((k) => bulkSel[k]);
    return findings.filter((f) => ids.includes(f.id)).map((f) => f.fingerprint);
  };
  const bulkTriage = async (status: string, ttlDays?: number) => {
    const fps = bulkFingerprints();
    if (fps.length === 0) return;
    for (const fp of fps) {
      try { await api.triage(fp, status, ttlDays); } catch { /* continue: report below */ }
    }
    showToast(ttlDays && ttlDays > 0
      ? `${fps.length} finding${fps.length === 1 ? "" : "s"} marked ${status.replace("_", " ")} (suppresses ${ttlDays} days)`
      : `${fps.length} finding${fps.length === 1 ? "" : "s"} marked ${status.replace("_", " ")}`, "ok");
    setBulkSel({});
    if (openScan) void openScanById(openScan.id); // refresh triage states
  };

  // analyst→pentester handoff (Session 7): send the selected findings to a
  // pentester child run - it inherits this scan's target model (no
  // re-profiling) and focuses on the selected assets
  const pentestSelected = async () => {
    const fps = bulkFingerprints();
    if (!openScan || fps.length === 0) return;
    try {
      const { scan_id } = await api.pentestHandoff(openScan.id, fps);
      setBulkSel({});
      setRunningId(scan_id);
      setLiveTarget(openScan.target);
      setLiveMode("pentester");
      setRefresh((n) => n + 1);
      setScreen("live");
      showToast(`pentester run launched - inherits this scan's target model · ${fps.length} finding${fps.length === 1 ? "" : "s"} focused`, "ok");
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  // restore a running scan after a page reload: re-attach the Live entry
  // (the server keeps the scan running; WS rejoins by scan id)
  // An autonomous run keeps a scan row under its own task id, but it has no
  // live scan stream and does not occupy the scan slot: the Autonomous screen
  // owns it, so those rows are never attached here.
  useEffect(() => {
    const candidates = scans.filter((s) => s.status === "running");
    if (runningId || candidates.length === 0) return;
    let stale = false;
    void (async () => {
      let autonomous: Set<string>;
      try {
        autonomous = new Set((await api.v2Tasks()).map((t) => t.id));
      } catch (e) {
        if (!String(e).includes("503")) return; // unknown: do not guess
        autonomous = new Set(); // no v2 engine, so every row is a regular scan
      }
      const running = candidates.find((s) => !autonomous.has(s.id));
      if (stale || !running) return;
      setRunningId(running.id);
      setLiveTarget(running.target);
      setLiveMode(running.mission || running.mode);
    })();
    return () => { stale = true; };
  }, [scans, runningId]);
  // poll the scan list every 5s while a scan runs, so History/Live stay fresh
  useEffect(() => {
    if (!runningId) return;
    const t = setInterval(() => setRefresh((n) => n + 1), 5000);
    return () => clearInterval(t);
  }, [runningId]);
  // keep the queue depth fresh while anything is queued or running
  useEffect(() => {
    if (queueDepth === 0 && !runningId) return;
    api.listQueue().then((q) => setQueueDepth(q.depth)).catch(() => { /* ignore */ });
  }, [runningId, refresh, queueDepth]);

  // ---- UX pass: palette, shortcuts, hash routing, onboarding flags ----
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  // repeater seed: a request sent from Findings / the scraper probe plan,
  // consumed by the Repeater screen as a new prefilled tab
  const [repSeed, setRepSeed] = useState<{ method: string; url: string; headers: Array<[string, string]>; body?: string; name?: string } | null>(null);
  const flag = (k: string): boolean => {
    try { return Boolean(JSON.parse(localStorage.getItem("zerqon.flags") || "{}")[k]); } catch { return false; }
  };
  const setFlag = (k: string) => {
    try {
      const f = JSON.parse(localStorage.getItem("zerqon.flags") || "{}");
      if (!f[k]) { f[k] = true; localStorage.setItem("zerqon.flags", JSON.stringify(f)); }
    } catch { /* ignore */ }
  };
  const [onboarded, setOnboarded] = useState(() => {
    try { return Boolean(localStorage.getItem("zerqon.onboarded")); } catch { return false; }
  });

  // close the mobile rail whenever the destination changes
  useEffect(() => { setNavOpen(false); }, [screen]);

  // hash routing: only deep links (#/findings/<scanId>) survive refresh
  // main screens (dashboard, scan, etc.) are NOT persisted - landing is the entry point
  useEffect(() => {
    const apply = () => {
      const h = window.location.hash.replace(/^#\/?/, "");
      if (!h) return;
      const [scr, id] = h.split("/");
      if (scr === "findings" && id) void openScanById(id);
    };
    apply();
    window.addEventListener("hashchange", apply);
    return () => window.removeEventListener("hashchange", apply);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    // only write hash for deep links (findings with scan ID)
    // main screens don't persist in URL - landing is the entry point
    const want = screen === "findings" && openScan ? `#/findings/${openScan.id}` : "";
    if (want && window.location.hash !== want) {
      window.history.replaceState(null, "", want);
    }
  }, [screen, openScan]);

  // keyboard shortcuts: Ctrl/Cmd+K palette, ? overlay, g+key navigation
  useEffect(() => {
    let gPending = false;
    let gTimer = 0;
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable)) return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
        return;
      }
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if (e.key === "?") { setShortcutsOpen((v) => !v); return; }
      if (e.key === "Escape") { setShortcutsOpen(false); return; }
      if (e.key === "[") { e.preventDefault(); toggleRail(); return; }
      if (gPending) {
        gPending = false;
        window.clearTimeout(gTimer);
        const dest = GO_SHORTCUTS[e.key.toLowerCase()];
        if (dest) { e.preventDefault(); setScreen(dest); }
        return;
      }
      if (e.key.toLowerCase() === "g") {
        gPending = true;
        gTimer = window.setTimeout(() => { gPending = false; }, 900);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.clearTimeout(gTimer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const openScanById = async (id: string) => {
    try {
      const [detail, fs] = await Promise.all([
        api.getScan(id),
        api.listFindings(id),
      ]);
      setOpenScan(detail.scan);
      setCounts(detail.counts ?? {});
      setFindings(fs);
      setSelected(null);
      setScreen("findings");
      setFlag("openedFindings");
      void loadNotes(id); // notebook (Session 3c)
      api.scanPlan(id).then((r) => setPlan(r.plan)).catch(() => setPlan(null)); // advisory plan (phase 4)
      api.listSuppressed(id).then(setSuppressed).catch(() => setSuppressed([])); // v4 A2: never hidden
    } catch (e) {
      setError(String(e));
    }
  };

  const addNote = async (body: string, fingerprint?: string) => {
    if (!openScan?.id || !body.trim()) return;
    try {
      await api.addScanNote(openScan.id, body.trim(), fingerprint);
      await loadNotes(openScan.id);
      showToast("note saved - it flows into reports and bounty exports", "ok");
    } catch (e) {
      setError(String(e));
    }
  };

  // ---- advisory local-AI analysis (phase 1) ----
  // AI passes live on the AI analyst screen; the findings screen shows the
  // stored plan and hydrates analyses on open.

  const removePlan = async () => {
    if (!openScan || !(await confirmDelete("Clear the next-step plan?", "The findings stay.", "Clear"))) return;
    try {
      await api.clearPlan(openScan.id);
      setPlan(null);
      showToast("plan cleared - findings untouched", "ok");
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  // ---- payload drafts (phase 5) ----

  const suggestPayload = async (f: Finding) => {
    try {
      const d = await api.suggestPayload(f.id);
      setPayloadDraft(d);
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  const openDraftInRepeater = () => {
    if (!payloadDraft) return;
    const seed = {
      method: payloadDraft.method,
      url: payloadDraft.url,
      headers: (payloadDraft.headers ?? []).map((h) => [h[0], h[1]] as [string, string]),
      body: payloadDraft.body ?? "",
      name: `✦ draft: ${selected?.title ?? "finding"}`,
    };
    setRepSeed(seed);
    setPayloadDraft(null);
    setScreen("repeater");
    showToast("draft loaded into the Repeater - nothing is sent until you press Send", "ok");
  };

  const runScan = async (force = false) => {
    setError("");
    if (!target.trim()) return;
    if (runningId && !force) {
      setGuard(true);
      return;
    }
    try {
      const { scan_id } = await api.startScan(target.trim(), mission, opts, activeWs);
      setRunningId(scan_id);
      setLiveTarget(target.trim());
      setLiveMode(mission);
      setRefresh((n) => n + 1);
      setScreen("live");
    } catch (e) {
      setError(String(e));
    }
  };

  // monitoring rerun (Session 3d): re-run the active workspace's latest
  // completed scan and open the delta against the previous run
  const rerunWs = async () => {
    if (!activeWs) return;
    try {
      const { scan_id, compare_to } = await api.rerunWorkspace(activeWs);
      setRunningId(scan_id);
      setLiveTarget(scans.find((s) => s.id === compare_to)?.target ?? "");
      setRefresh((n) => n + 1);
      setScreen("live");
      showToast(compare_to ? "monitoring run started - will compare against the previous scan" : "monitoring run started", "ok");
    } catch (e) {
      setError(String(e));
    }
  };

  // scan queue (Session 4): enqueue the current form when the slot is busy
  const queueCurrent = async () => {
    setError("");
    if (!target.trim()) return;
    try {
      const r = await api.queueScan(target.trim(), mission, opts, activeWs);
      if (r.queued) {
        setQueueDepth(Number(r.queue_depth ?? "0"));
        showToast(`queued - ${r.queue_depth ?? 1} scan(s) waiting`, "ok");
      } else if (r.scan_id) {
        // nothing was running: it started immediately
        setRunningId(r.scan_id);
        setLiveTarget(target.trim());
        setRefresh((n) => n + 1);
        setScreen("live");
      }
    } catch (e) {
      setError(String(e));
    }
  };

  const markTriage = async (fingerprint: string, status: string, ttlDays?: number) => {
    try {
      await api.triage(fingerprint, status, ttlDays);
      setFlag("triaged");
      showToast(ttlDays && ttlDays > 0
        ? `marked ${status.replace("_", " ")} (suppresses for ${ttlDays} days)`
        : `marked ${status.replace("_", " ")}`, "ok");
      // optimistic update: keep the drawer open and show the decision at once
      setFindings((prev) =>
        prev.map((f) => (f.fingerprint === fingerprint ? { ...f, triage_status: status } : f)),
      );
      setSelected((prev) =>
        prev && prev.fingerprint === fingerprint ? { ...prev, triage_status: status } : prev,
      );
    } catch (e) {
      setError(String(e));
    }
  };

  // un-suppress (v4 A2): the operator reviewed a suppressed candidate and
  // wants the scanner to re-evaluate it next run - drop the record, and if
  // triage memory was the reason, flip the FP verdict to confirmed.
  const unSuppress = async (c: SuppressedCandidate) => {
    try {
      if (c.reason.includes("triage memory")) {
        await api.triage(c.fingerprint, "confirmed", 0);
      }
      await api.deleteSuppressed(c.id);
      setSuppressed((prev) => prev.filter((s) => s.id !== c.id));
      showToast("un-suppressed - the scanner re-evaluates it next run", "ok");
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  // stop a running scan (scanbar chip, history rows)
  const stopScanById = async (id: string) => {
    try {
      await api.stopScan(id);
      showToast("scan stop requested", "info");
    } catch (e) {
      showToast(String(e), "err");
    }
    setRefresh((n) => n + 1);
  };

  // delete a completed/failed scan and all its children (audit P3:
  // history could previously only grow)
  const deleteScanById = async (id: string) => {
    const target = scans.find((s) => s.id === id)?.target ?? "";
    if (!(await confirmDelete("Delete this scan?", `${target ? target + ": its" : "Its"} findings and evidence are deleted too. This cannot be undone.`))) return;
    try {
      await api.deleteScan(id);
      showToast("scan deleted", "ok");
      if (openScan?.id === id) {
        setOpenScan(null);
        setFindings([]);
        setScreen("history");
      }
    } catch (e) {
      setError(String(e));
    }
    setRefresh((n) => n + 1);
  };

  // track scan completion even when the live screen is not open; clears the
  // running chip and the Live sidebar entry once the scan settles
  useEffect(() => {
    if (!runningId) return;
    const t = setInterval(async () => {
      try {
        const d = await api.getScan(runningId);
        if (d.scan.status !== "running") {
          setRunningId("");
          setRefresh((n) => n + 1);
          if (screen === "live") setScreen("scan");
        }
      } catch {
        /* transient API errors: keep polling */
      }
    }, 2000);
    return () => clearInterval(t);
  }, [runningId, screen]);

  // "Stop it and start new" from the guard modal
  const stopAndStart = async () => {
    setGuard(false);
    const old = runningId;
    if (!old) return;
    try {
      await api.stopScan(old);
    } catch {
      /* 409 = not running in this process (orphaned/finished): force-stopped server-side */
    }
    // wait for the old scan to settle before starting the new one
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 500));
      try {
        const d = await api.getScan(old);
        if (d.scan.status !== "running") break;
      } catch {
        break;
      }
    }
    setRunningId("");
    runScan(true); // force: skip the guard, the old scan is settled
  };

  if (screen === "landing") {
    return (
      <>
        <Landing
          onLaunch={() => setScreen("dashboard")}
          onModules={() => setScreen("modules")}
          skip={skipLanding}
          onSkip={(skip) => {
            setSkipLanding(skip);
            try {
              if (skip) localStorage.setItem(SKIP_LANDING_KEY, "1");
              else localStorage.removeItem(SKIP_LANDING_KEY);
            } catch { /* ignore */ }
          }}
        />
        <Toasts />
      </>
    );
  }

  return (
    <div className={`app ${navOpen ? "nav-open" : ""}${rail ? " nav-collapsed" : ""}`}>
      <button
        className="nav-toggle"
        aria-label={navOpen ? "close navigation" : "open navigation"}
        aria-expanded={navOpen}
        onClick={() => setNavOpen((v) => !v)}
      >
        <Icon name={navOpen ? "close" : "menu"} size={18} />
      </button>
      {navOpen && <div className="nav-scrim" aria-hidden="true" onClick={() => setNavOpen(false)} />}
      <Sidebar
        screen={screen}
        onGo={setScreen}
        runningId={runningId}
        runningTarget={liveTarget}
        findingsCount={findings.length || stats?.findings || 0}
        liveRequests={stats?.requests}
        workspaces={workspaces}
        activeWorkspace={activeWs}
        onWorkspace={pickWorkspace}
        queueDepth={queueDepth}
        collapsed={rail}
        onToggleCollapsed={toggleRail}
        onSearch={() => setPaletteOpen(true)}
        onShortcuts={() => setShortcutsOpen(true)}
      />
      <Palette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onGo={setScreen}
        scans={scans}
        onOpenScan={(id) => void openScanById(id)}
        runningId={runningId}
        runningTarget={liveTarget}
        onStopScan={(id) => { void stopScanById(id); showToast("scan stop requested", "info"); }}
      />
      {shortcutsOpen && <ShortcutsModal onClose={() => setShortcutsOpen(false)} />}
      <Toasts />
      <ConfirmHost />
      {guard && (
        <div className="modal-back" onClick={() => setGuard(false)}>
          <div className="modal panel guard" onClick={(e) => e.stopPropagation()}>
            <div className="modal-head">
              <div className="row1"><span className="chip info">running</span></div>
              <h3>A scan is already running</h3>
              <p className="muted small mono">{liveTarget} · {liveMode}</p>
            </div>
            <div className="modal-body">
              <p className="muted">Only one scan runs at a time. You can watch it live, or stop it before starting another.</p>
            </div>
            <div className="modal-foot">
              <button className="b" onClick={() => setGuard(false)}>Cancel</button>
              <button className="b" onClick={() => { setGuard(false); setScreen("live"); }}>Go to live scan</button>
              <button className="b danger" onClick={() => void stopAndStart()}>Stop it and start new</button>
            </div>
          </div>
        </div>
      )}

      <main className="content">
        {screen === "dashboard" && (
          <>
            <DashboardScreen
              intro={!onboarded && (
              <OnboardingCard
                done={{
                  started: scans.length > 0,
                  openedFindings: flag("openedFindings"),
                  triaged: flag("triaged"),
                  exported: flag("exported"),
                }}
                onDismiss={() => {
                  try { localStorage.setItem("zerqon.onboarded", "1"); } catch { /* ignore */ }
                  setOnboarded(true);
                }}
              />
            )}
              stats={stats}
              scans={scans}
              onOpenScan={openScanById}
              onGoScan={() => setScreen("scan")}
              workspace={workspaces.find((w) => w.id === activeWs)}
              onRerun={() => void rerunWs()}
            />
          </>
        )}

        {screen === "target" && <TargetScreen scanId={openScan?.id ?? runningId} target={openScan?.target ?? liveTarget} />}

        {screen === "recon" && <ReconScreen scanId={openScan?.id ?? runningId} target={openScan?.target ?? liveTarget} />}

        {screen === "brain" && <BrainScreen scanId={openScan?.id ?? runningId} target={openScan?.target ?? liveTarget} mission={openScan?.mission} />}

        {screen === "extracted" && <ExtractedScreen workspaceId={activeWs} scanId={openScan?.id ?? null} />}

        {screen === "repeater" && (
          <RepeaterScreen
            activeWs={activeWs}
            seed={repSeed}
            onSeedConsumed={() => setRepSeed(null)}
          />
        )}

        {screen === "export" && (
          <ExportScreen
            workspaceId={activeWs}
            workspaceName={workspaces.find((w) => w.id === activeWs)?.name}
            assetContext={workspaces.find((w) => w.id === activeWs)?.asset_context}
            scans={scans.filter((s) => s.workspace_id === activeWs)}
          />
        )}
        {screen === "compare" && <CompareScreen scans={scans} baseId={openScan?.id ?? null} onOpenScan={openScanById} />}

        {screen === "reasoning" && <ReasoningScreen scanId={openScan?.id ?? runningId} />}

        {screen === "live" && runningId && (
          <LiveScan
            scanId={runningId}
            target={liveTarget}
            mode={liveMode}
            onBack={() => setScreen("scan")}
            onFinish={(status) => {
              setRunningId("");
              setRefresh((n) => n + 1);
              if (status === "completed") {
                openScanById(runningId);
              } else {
                setScreen("dashboard");
              }
            }}
          />
        )}
        {screen === "live" && !runningId && (
          <>
            <header className="scr-head">
              <h2>Live scan</h2>
              <Help about="Live scan">
                  The live event stream appears here while a scan is running. Start a task,
                  or open a completed scan from History to review its transcript.
                </Help>
            </header>
            <div className="panel soon">
              <p><b>No scan is running.</b></p>
              <p className="muted" style={{ marginTop: 6 }}>
                Start a new task to watch discovery, probes and findings stream in real time.
              </p>
              <div style={{ display: "flex", gap: 8, marginTop: 12, flexWrap: "wrap" }}>
                <button className="b main" onClick={() => setScreen("scan")}>Start a task</button>
                <button className="b" onClick={() => setScreen("history")}>Browse history</button>
              </div>
            </div>
          </>
        )}

        {screen === "scan" && (
          <>
            <header className="scr-head">
              <h2>New task</h2>
              <Help about="New task">
                  Point the scanner at a target and choose what the brain should do. Scans run one at a time;
                  queue the next target while the current one is live.
                </Help>
            </header>
            <div className="panel scanbar">
              <input
                type="text"
                placeholder="https://your-target.example"
                spellCheck={false}
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && runScan()}
              />
              <button className="b main" onClick={() => void runScan()}>GO</button>
              {runningId && (
                <button className="b" onClick={() => void queueCurrent()} title="add this target to the scan queue - it launches when the current scan finishes">
                  + Queue
                </button>
              )}
              {queueDepth > 0 && (
                <span className="chip info mono small" title="scans waiting in the queue">{queueDepth} queued</span>
              )}
              {runningId && (
                <div className="run-chip" onClick={() => setScreen("live")} title="view live scan">
                  <span className="dot-live small" />
                  <span className="mono small">running</span>
                  <button
                    className="b sm danger"
                    title="stop scan"
                    onClick={(e) => { e.stopPropagation(); void stopScanById(runningId); }}
                  >
                    ■
                  </button>
                </div>
              )}
            </div>

            {error && <div className="panel err mono">{error}</div>}

            <h2 className="sect">What should the brain do?</h2>
            <div className="mission-grid">
              {MISSIONS.map((m) => (
                <div
                  key={m.key}
                  className={`mission-card ${mission === m.key ? "on" : ""}`}
                  onClick={() => setMission(m.key)}
                  title={m.blurb}
                >
                  <div className="row1">
                    <span className="m-ic">{m.icon}</span>
                    <b>{m.name}</b>
                    <span className="chip info mono">{m.budget}</span>
                  </div>
                  <p className="muted small">{m.blurb}</p>
                </div>
              ))}
            </div>

            <div className="panel llm-toggle-row">
              <label className="perm mono">
                <input type="checkbox" checked={opts.llm_analysis} onChange={(e) => setOpt("llm_analysis", e.target.checked)} />
                Analyze findings with local AI after the scan
              </label>
              <details className="disc">
                <summary>Advanced ▾</summary>
                <div className="disc-body">
                  <p className="muted small" style={{ margin: "4px 0 0" }}>
                    Advisory only: a local model reviews the stored evidence and suggests priority and manual
                    checks. It never sends a request and never changes a verdict. Configure the model in Settings - Local AI.
                  </p>
                  {mission === "pentester" && (
                    <p className="muted small" style={{ margin: "6px 0 0", color: "var(--high)" }}>
                      Pentester mode goes for proof of impact: chains, breach paths and read-only extraction evidence.
                      It never writes, deletes or floods - evidence is captured request/response proof.
                    </p>
                  )}
                </div>
              </details>
            </div>

            <details className="panel subpanel">
              <summary className="muted small">
                <b>Overview & recent scans</b>
                <span className="count">{stats?.requests ?? 0} req · {stats?.assets ?? 0} assets · {stats?.findings ?? 0} findings · risk {stats?.risk_score ?? 0}/100</span>
              </summary>
              <div className="stats" style={{ marginTop: 10 }}>
                <div className="panel stat">
                  <div className="label">Assets discovered</div>
                  <div className="num">{stats?.assets ?? 0}</div>
                  <div className="bar"><i style={{ width: `${Math.min(100, (stats?.assets ?? 0))}%` }} /></div>
                </div>
                <div className="panel stat">
                  <div className="label">Requests sent</div>
                  <div className="num">{(stats?.requests ?? 0).toLocaleString()}</div>
                  <div className="bar"><i style={{ width: "38%" }} /></div>
                </div>
                <div className="panel stat">
                  <div className="label">Findings</div>
                  <div className="num"><em>{stats?.findings ?? 0}</em></div>
                  <div className="bar warn"><i style={{ width: `${Math.min(100, (stats?.findings ?? 0) * 5)}%` }} /></div>
                </div>
                <div className="panel stat">
                  <div className="label">Risk score</div>
                  <div className="num">{stats?.risk_score ?? 0}<span className="of">/100</span></div>
                  <div className={`bar ${(stats?.risk_score ?? 0) >= 50 ? "warn" : ""}`}><i style={{ width: `${stats?.risk_score ?? 0}%` }} /></div>
                </div>
              </div>
              {stats?.target && (
                <p className="muted small stats-for">latest scan: <span className="mono">{stats.target}</span> - {stats.mode}</p>
              )}
              <h2 className="sect">Recent scans</h2>
              <table>
                <thead>
                  <tr><th>Target</th><th>Mode</th><th>Date</th><th>Duration</th><th>Status</th><th>Severity</th></tr>
                </thead>
                <tbody>
                  {scans.slice(0, 8).map((s) => (
                    <tr key={s.id} className="clickable" onClick={() => openScanById(s.id)}>
                      <td className="mono">{s.target}</td>
                      <td><span className="chip info">{s.mode}</span></td>
                      <td className="mono muted">{s.started_at ? new Date(s.started_at).toLocaleString() : "-"}</td>
                      <td className="mono">{fmtDuration(s.duration_seconds)}</td>
                      <td><StatusRing scan={s} /></td>
                      <td><SevCounts counts={s.counts} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </details>
          </>
        )}

        {screen === "history" && (
          <HistoryScreen
            scans={scans}
            onOpenScan={openScanById}
            onNewScan={() => setScreen("scan")}
            onStop={(id) => void stopScanById(id)}
            onDelete={(id) => void deleteScanById(id)}
          />
        )}

        {screen === "workspaces" && (
          <WorkspacesScreen
            workspaces={workspaces}
            activeWs={activeWs}
            onWorkspace={pickWorkspace}
            onWsChanged={() => setRefresh((n) => n + 1)}
          />
        )}

        {screen === "modules" && <ModulesScreen />}

        {screen === "templates" && <TemplatesScreen />}

        {screen === "scraper" && (
          <ScraperScreen
            activeWs={activeWs}
            lastTarget={scans[0]?.target ?? ""}
            authCookie={opts.auth_cookie}
            onSendToRepeater={(seed) => { setRepSeed(seed); setScreen("repeater"); }}
            onOpenAgents={() => setScreen("agents")}
          />
        )}

        {screen === "hammer" && <HammerScreen scans={scans} />}
        {screen === "autonomous" && <AutonomousScreen />}

        {screen === "ai" && (
          <AIScreen
            scans={scans}
            activeScanId={openScan?.id ?? null}
            onOpenFindings={(id) => void openScanById(id)}
            onOpenAgents={() => setScreen("agents")}
          />
        )}

        {screen === "agents" && (
          <AgentsScreen
            scans={scans}
            onOpenScan={(id) => void openScanById(id)}
          />
        )}

        {screen === "interceptrules" && <InterceptRulesScreen />}
        {screen === "approvals" && <ApprovalsScreen />}
        {screen === "browser" && <BrowserScreen />}
        {screen === "traffic" && <TrafficScreen />}
        {screen === "llm" && <LLMScreen />}
        {screen === "lab" && <LabScreen />}
        {screen === "modeloutput" && <ModelStreamScreen />}
        {screen === "coverage" && <GraphScreen onOpenAutonomous={() => setScreen("autonomous")} />}
        {screen === "surface" && <SurfaceScreen />}
        {screen === "chat" && (
          <ChatScreen
            seed={chatSeed}
            onSeedDone={() => setChatSeed(null)}
          />
        )}
        {screen === "logs" && <LogsScreen />}
        {screen === "agentregistry" && <AgentRegistryScreen />}

        {screen === "settings" && (
          <SettingsScreen
            opts={opts}
            setOpt={setOpt}
            lastTarget={scans[0]?.target ?? ""}
          />
        )}


        {screen === "findings" && !openScan && (
          <>
            <h2 className="sect">Findings</h2>
            <div className="panel soon">
              <p><b>No scan open.</b></p>
              <p className="muted">
                Findings belong to a scan. Open one from <b>History</b>, follow a <b>live</b> scan, or
                start a new one from the Scan screen.
              </p>
              <div className="pill-row" style={{ marginTop: 12 }}>
                <button className="b main" onClick={() => setScreen("history")}>Browse history</button>
                <button className="b" onClick={() => setScreen("scan")}>Start a scan</button>
              </div>
            </div>
          </>
        )}

        {screen === "findings" && openScan && (
          <div className={`ev ${selected ? "" : "no-drawer"}`}>
            <div className="ev-table-wrap">
              <div className="detail-head">
                <button className="b" onClick={() => setScreen("scan")}>← Back</button>
                <span className="mono">{openScan.target}</span>
                <span className={`badge status-${openScan.status}`}>{openScan.status}</span>
                <div className="detail-side">
                  <span className="muted small mono">
                    {openScan.mode} · {openScan.requests.toLocaleString()} req · {fmtDuration(openScan.duration_seconds)}
                  </span>
                  <div className="row-actions">
                    {/* v4 H: one Export dropdown replaces five links + the AI link */}
                    <ExportDropdown
                      scanID={openScan.id}
                      findingCount={findings.length}
                      onExported={() => { setFlag("exported"); }}
                      onOpenAnalyst={() => setScreen("ai")}
                    />
                    <span className="vdiv" />
                    <button className="b sm"
                      title="select every vulnerable + suspected finding for the pentester handoff" onClick={() => {
                        const next: Record<string, boolean> = {};
                        findings.forEach((f) => { if (f.verdict === "vulnerable" || f.verdict === "suspected") next[f.id] = true; });
                        setBulkSel(next);
                      }}>Select vuln+susp.</button>
                  </div>
                </div>
              </div>
              <div className="stats">
                {["critical", "high", "medium", "low"].map((sev) => (
                  <div key={sev} className="panel stat">
                    <div className="label">{sev}</div>
                    <div className={`num sev-${sev}`}>{counts[sev] ?? 0}</div>
                  </div>
                ))}
              </div>
              {/* v4 H: trust & transparency - waterfall, reachability, agent seeds */}
              <ScanTrust scan={openScan} />

              {suppressed.length > 0 && (
                <details className="panel subpanel"
                  open={suppressedOpen} onToggle={(e) => setSuppressedOpen((e.target as HTMLDetailsElement).open)}>
                  <summary className="muted small">
                    Suppressed by the verify pipeline ({suppressed.length}) - reviewed, never hidden
                  </summary>
                  <p className="muted small">
                    These candidates were declined (soft-404 / WAF-blocked / triage memory / below threshold).
                    Un-suppressing drops the record: the scanner re-evaluates the candidate on the next run.
                  </p>
                  <div className="meta-stack">
                    {suppressed.map((c) => (
                      <div key={c.id} className="meta-row">
                        <span className="chip info mono">{c.module}</span>
                        <span className="wrap-anywhere">{c.title}</span>
                        <span className="muted small mono" title={c.candidate_json}>reason: {c.reason}</span>
                        <button className="b sm push"
                          title="drop this suppression record - re-evaluated next run"
                          onClick={() => void unSuppress(c)}>Un-suppress</button>
                      </div>
                    ))}
                  </div>
                </details>
              )}
              {plan && (
                <details className="panel subpanel ai">
                  <summary className="muted small">
                    <b>✦ AI next-step plan</b>
                    <span className="count">{plan.steps.length} steps</span>
                    <span className="push-row">
                      <button className="b sm" onClick={(e) => { e.stopPropagation(); void removePlan(); }}>Clear plan</button>
                    </span>
                  </summary>
                  <p className="muted small">
                    Advisory suggestions from a local model ({plan?.model}, prompt v{plan?.prompt_version}) - the planner
                    cannot run anything; every step is a manual check you choose to do.
                  </p>
                  {plan && (
                    <>
                      {plan.summary && <p>{plan.summary}</p>}
                      <ol className="plan-steps">
                        {[...plan.steps].sort((a, b) => b.priority - a.priority).map((s, i) => (
                          <li key={i}>
                            <b>{s.title}</b> <span className={`chip ${s.priority >= 4 ? "high" : s.priority >= 3 ? "med" : "low"}`}>p{s.priority}</span>
                            {s.focus && <span className="mono muted small" style={{ marginLeft: 6 }}>{s.focus}</span>}
                            {s.why && <div className="muted small">why: {s.why}</div>}
                            {s.how && <div className="muted small">how: {s.how}</div>}
                          </li>
                        ))}
                      </ol>
                    </>
                  )}
                </details>
              )}
              <h2 className="sect">Findings ({(() => {
                const n = findings.filter((f) =>
                  (!fSev || f.severity === fSev) &&
                  (!fMod || f.module === fMod) &&
                  (!fText || (f.title + f.asset + f.description).toLowerCase().includes(fText.toLowerCase())));
                return fSev || fMod || fText ? `${n.length} of ${findings.length}` : `${findings.length}`;
              })()})</h2>
              <div className="panel fbar">
                <Select value={fSev} onChange={setFSev}
                  options={[{ value: "", label: "All severities" }, ...["critical", "high", "medium", "low", "info"].map((s) => ({ value: s, label: s }))]} />
                <Select value={fMod} onChange={setFMod}
                  options={[{ value: "", label: "All modules" }, ...[...new Set(findings.map((f) => f.module))].sort().map((m) => ({ value: m, label: m }))]} />
                <input type="text" placeholder="filter by title, asset, description..." value={fText}
                  onChange={(e) => setFText(e.target.value)} />
              </div>
              {(() => {
                const sevRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
                const filtered = findings
                  .filter((f) =>
                    (!fSev || f.severity === fSev) &&
                    (!fMod || f.module === fMod) &&
                    (!fText || (f.title + f.asset + f.description).toLowerCase().includes(fText.toLowerCase())));
                const sorted = [...filtered].sort((a, b) => {
                  let d = 0;
                  if (sortKey === "severity") d = (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9);
                  else if (sortKey === "confidence") d = a.confidence - b.confidence;
                  else if (sortKey === "title") d = a.title.localeCompare(b.title);
                  else if (sortKey === "ai") d = (a.analysis?.priority ?? 9) - (b.analysis?.priority ?? 9);
                  else d = a.module.localeCompare(b.module);
                  return d * sortDir;
                });
                const arrow = (k: string) => (sortKey === k ? (sortDir === -1 ? " ↓" : " ↑") : "");
                const bulkCount = Object.values(bulkSel).filter(Boolean).length;
                return (
                  <>
                    {bulkCount > 0 && (
                      <div className="bulkbar panel">
                        <span className="mono small">{bulkCount} selected</span>
                        <button className="btn-tri fp" onClick={() => void bulkTriage("false_positive")}
                          title="suppress forever">Mark FP</button>
                        <button className="btn-tri fp" onClick={() => void bulkTriage("false_positive", 90)}
                          title="suppress for 90 days, then re-evaluate (v4 TTL)">Mark FP 90d</button>
                        <button className="btn-tri ignore" onClick={() => void bulkTriage("ignored")}>Ignore</button>
                        <button className="btn-tri confirm" onClick={() => void bulkTriage("confirmed")}>Confirm</button>
                        <button className="b sm main" title="launch a pentester child run for these findings - inherits this scan's target model, no re-profiling" onClick={() => void pentestSelected()}>
                          ⛓ Pentest this
                        </button>
                        <button className="b" onClick={() => setBulkSel({})}>Clear</button>
                      </div>
                    )}
                    <div className="panel">
                      <table>
                        <thead>
                          <tr>
                            <th style={{ width: 30 }}><input type="checkbox" checked={filtered.length > 0 && filtered.every((f) => bulkSel[f.id])} onChange={(e) => {
                              const next = { ...bulkSel };
                              filtered.forEach((f) => { next[f.id] = e.target.checked; });
                              setBulkSel(next);
                            }} /></th>
                            <th className="sortable" onClick={() => { setSortKey("severity"); setSortDir(sortKey === "severity" && sortDir === 1 ? -1 : 1); }}>Severity{arrow("severity")}</th>
                            <th className="sortable" onClick={() => { setSortKey("title"); setSortDir(sortKey === "title" && sortDir === 1 ? -1 : 1); }}>Title{arrow("title")}</th>
                            <th>Verdict</th>
                            <th className="sortable" onClick={() => { setSortKey("confidence"); setSortDir(sortKey === "confidence" && sortDir === 1 ? -1 : 1); }}>Confidence{arrow("confidence")}</th>
                            <th className="sortable" title="advisory local-AI priority (1-5) - a second opinion, never the verdict" onClick={() => { setSortKey("ai"); setSortDir(sortKey === "ai" && sortDir === 1 ? -1 : 1); }}>AI{arrow("ai")}</th>
                            <th className="sortable" onClick={() => { setSortKey("module"); setSortDir(sortKey === "module" && sortDir === 1 ? -1 : 1); }}>Module{arrow("module")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {sorted.map((f) => (
                            <tr
                              key={f.id}
                              className={`clickable ${selected?.id === f.id ? "selected" : ""}`}
                              onClick={() => setSelected(f)}
                              tabIndex={0}
                              onKeyDown={(e) => { if (e.key === "Enter" && e.target === e.currentTarget) setSelected(f); }}
                            >
                              <td onClick={(e) => e.stopPropagation()}>
                                <input type="checkbox" checked={Boolean(bulkSel[f.id])} onChange={(e) => setBulkSel({ ...bulkSel, [f.id]: e.target.checked })} />
                              </td>
                              <td><SevChip sev={f.severity} /></td>
                              <td>
                                <div>{f.title}</div>
                                <div className="mono small asset">{f.asset}</div>
                              </td>
                              <td><VerdictBadge v={f.verdict} /></td>
                              <td className="mono" title="calibrated 0-1: body difference + reproducibility + status delta blended with the module's prior - full breakdown in the Confidence tab">
                                {Math.round(f.confidence * 100)}%
                              </td>
                              <td title={f.analysis ? `advisory only: ${f.analysis.assessment.replace("_", " ")} · ${f.analysis.model}${f.analysis.pass === "deep" ? " (deep)" : ""}` : "no AI annotation"}>
                                {f.analysis ? (
                                  <span
                                    className={`chip ${f.analysis.assessment === "likely_real" ? "high" : f.analysis.assessment === "needs_manual" ? "med" : "low"}`}
                                    style={{ cursor: "help" }}
                                  >
                                    ✦ {f.analysis.priority}
                                  </span>
                                ) : (
                                  <span className="muted small">-</span>
                                )}
                              </td>
                              <td className="mono muted">{f.module}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </>
                );
              })()}
            </div>
            {selected && (
              <EvidenceDrawer
                finding={selected}
                onTriage={markTriage}
                onClose={() => setSelected(null)}
                onAskChat={(f) => {
                  const asset = f.asset || openScan?.target || liveTarget || "";
                  setChatSeed({
                    title: "Finding: " + f.title,
                    workspaceId: openScan?.workspace_id || activeWs || "",
                    message: `Tell me about this finding: "${f.title}" - severity ${f.severity}, verdict ${f.verdict}, on ${asset}. What did we catch here, what is the evidence, and what should I check next?`,
                  });
                  setSelected(null);
                  setScreen("chat");
                }}
                onSendToRepeater={(f) => {
                  const seed = requestFromFinding(f);
                  let url = seed.url;
                  if (url && !/^https?:\/\//i.test(url)) {
                    // relative asset (path-only finding): resolve against the scan target
                    const base = openScan?.target || liveTarget || "";
                    url = base.replace(/\/+$/, "") + (url.startsWith("/") ? url : "/" + url);
                  }
                  setRepSeed({ method: seed.method, url, headers: seed.headers, body: seed.body, name: f.title });
                  setScreen("repeater");
                }}
                notes={scanNotes.filter((n) => n.fingerprint === selected.fingerprint)}
                onAddNote={(body) => void addNote(body, selected.fingerprint)}
                onSuggestPayload={(f) => void suggestPayload(f)}
              />
            )}
          </div>
        )}
        {payloadDraft && (
          <div className="panel soon overlay">
            <div className="overlay-card">
              <div className="panel-head">
                <b>✦ Payload draft - advisory only, nothing is sent</b>
                <button className="b" onClick={() => setPayloadDraft(null)}>close</button>
              </div>
              <p className="muted small" style={{ marginTop: 6 }}>
                Local model {payloadDraft.model}, prompt v{payloadDraft.prompt_version}. This is a suggestion - the
                scanner never auto-fires it. Review it, edit it, and press Send in the Repeater yourself.
              </p>
              {payloadDraft.repeat && (
                <div className="ribbon" style={{ marginTop: 8 }}>
                  ≈ This draft repeats the request the scanner already sent{payloadDraft.variation ? " - see the stated reason below" : ""}. Treat it as a re-check, not a new test.
                </div>
              )}
              <div className="set-card-label">
                Request line
                <pre className="evpre">{payloadDraft.method} {payloadDraft.url}</pre>
              </div>
              {(payloadDraft.headers ?? []).length > 0 && (
                <div className="set-card-label">
                  Headers
                  <pre className="evpre">
                    {(payloadDraft.headers ?? []).map(([k, v]) => `${k}: ${v}`).join("\n")}
                  </pre>
                </div>
              )}
              {payloadDraft.body && (
                <div className="set-card-label">
                  Body
                  <pre className="evpre">{payloadDraft.body}</pre>
                </div>
              )}
              {payloadDraft.explanation && (
                <div className="set-card-label">
                  Why this request
                  <p className="desc">{payloadDraft.explanation}</p>
                </div>
              )}
              {payloadDraft.variation && (
                <div className="set-card-label">
                  What's different from the recorded request
                  <p className="desc">{payloadDraft.variation}</p>
                </div>
              )}
              {payloadDraft.expect_true && (
                <div className="muted small" style={{ marginTop: 8 }}><b>True positive looks like:</b> {payloadDraft.expect_true}</div>
              )}
              {payloadDraft.expect_false && (
                <div className="muted small" style={{ marginTop: 4 }}><b>False positive looks like:</b> {payloadDraft.expect_false}</div>
              )}
              {payloadDraft.safety_note && (
                <div className="muted small" style={{ marginTop: 4 }}><b>Safety note:</b> {payloadDraft.safety_note}</div>
              )}
              <div className="pill-row" style={{ marginTop: 14 }}>
                <button className="b main" onClick={() => openDraftInRepeater()}>Open in Repeater (nothing is sent yet)</button>
                <button className="b" onClick={() => { navigator.clipboard?.writeText(`${payloadDraft.method} ${payloadDraft.url}`); showToast("copied request line", "ok"); }}>Copy request line</button>
                <button className="b" onClick={() => setPayloadDraft(null)}>Discard</button>
              </div>
            </div>
          </div>
        )}
      </main>    </div>
  );
}
