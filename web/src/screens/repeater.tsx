import { useEffect, useRef, useState } from "react";
import { confirmDelete } from "../components/confirm";
import { useKept } from "../hooks/useKept";
import { api, type RepeaterHistoryEntry, type RepeaterTab } from "../api";
import { showToast, useErrorToast } from "../components/toast";

// Repeater workbench - the Burp Suite layout: tab strip on top, raw HTTP
// request editor LEFT, raw response RIGHT, both filling all available
// space with internal scrolling. Free-form target - the operator types
// any URL and owns the authorization. Rails are server-side: method
// whitelist, 60/hour budget, rate-limited client.
//
// The request is one raw block ("POST /path HTTP/1.1" + headers + blank
// line + body). The request line carries the ABSOLUTE URL so Send can
// hand it straight to the backend; a relative path resolves against the
// tab's stored URL.

const HISTORY_CAP = 20;

function hostOf(u: string) {
  try { return new URL(u).host; } catch { return ""; }
}

// rawFromTab renders the stored draft as a raw HTTP request block.
function rawFromTab(t: RepeaterTab): string {
  let hdrs: Record<string, string> = {};
  try { hdrs = JSON.parse(t.headers || "{}") as Record<string, string>; } catch { /* {} */ }
  const lines: string[] = [];
  let path = "/";
  try {
    const u = new URL(t.url);
    path = u.pathname + u.search;
    lines.push(`${t.method || "GET"} ${path} HTTP/1.1`);
    lines.push(`Host: ${u.host}`);
  } catch {
    lines.push(`${t.method || "GET"} ${t.url} HTTP/1.1`);
  }
  for (const [k, v] of Object.entries(hdrs)) {
    if (k.toLowerCase() === "host") continue;
    lines.push(`${k}: ${v}`);
  }
  lines.push("", t.body || "");
  return lines.join("\n");
}

// parseRaw splits a raw request block back into sendable fields. The
// request line may carry an absolute URL or a path (resolved against the
// tab's stored URL).
function parseRaw(raw: string, fallbackURL: string): { method: string; url: string; headers: Record<string, string>; body: string } {
  const lines = raw.split("\n").map((l) => l.replace(/\r$/, ""));
  const m = (lines[0] || "").match(/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)(?:\s+HTTP\/[\d.]+)?\s*$/);
  if (!m) throw new Error("first line must be: METHOD url HTTP/1.1");
  const headers: Record<string, string> = {};
  let i = 1;
  for (; i < lines.length && lines[i].trim() !== ""; i++) {
    const c = lines[i].indexOf(":");
    if (c > 0) headers[lines[i].slice(0, c).trim()] = lines[i].slice(c + 1).trim();
  }
  const body = lines.slice(i + 1).join("\n");
  let target = m[2];
  if (!/^https?:\/\//i.test(target)) {
    if (!fallbackURL) throw new Error("relative path but no base URL on this tab");
    target = new URL(target, fallbackURL).toString();
  }
  return { method: m[1], url: target, headers, body };
}

// Draft autosave, one timer per tab. The timers live outside the screen, so
// switching tabs or leaving right after typing still saves.
const saveTimers = new Map<string, number>();
function saveSoon(t: RepeaterTab, raw: string) {
  window.clearTimeout(saveTimers.get(t.id));
  saveTimers.set(t.id, window.setTimeout(() => {
    saveTimers.delete(t.id);
    try {
      const p = parseRaw(raw, t.url);
      void api.updateRepeaterTab(t.id, {
        name: t.name, method: p.method, url: p.url,
        headers: JSON.stringify(p.headers), body: p.body,
      }).catch(() => {});
    } catch { /* unparseable draft: save nothing, Send will explain */ }
  }, 900));
}

export function RepeaterScreen(props: {
  activeWs: string;
  seed: { method: string; url: string; headers: Array<[string, string]>; body?: string; name?: string } | null;
  onSeedConsumed: () => void;
}) {
  const [tabs, setTabs] = useState<RepeaterTab[]>([]);
  const [activeID, setActiveID] = useKept<string>("repeater.activeID", "");
  // One draft per tab, so switching tabs or screens never loses an edit.
  const [drafts, setDrafts] = useKept<Record<string, string>>("repeater.drafts", {});
  const raw = drafts[activeID] ?? "";
  const setRaw = (text: string, id = activeID) => setDrafts((d) => ({ ...d, [id]: text }));
  const [resp, setResp] = useState<{ status: number; duration_ms: number; headers: Record<string, string>; body: string } | null>(null);
  const [sending, setSending] = useState(false);
  const [err, setErr] = useState("");
  useErrorToast(err);
  const [histOpen, setHistOpen] = useState(false);
  const seededRef = useRef(false);

  const loadTabs = async (preferID?: string) => {
    const list = await api.listRepeaterTabs(props.activeWs).catch(() => []);
    setTabs(list);
    setActiveID((cur) => {
      if (preferID && list.some((t) => t.id === preferID)) return preferID;
      if (list.some((t) => t.id === cur)) return cur;
      return list[0]?.id ?? "";
    });
  };

  useEffect(() => { void loadTabs(); }, [props.activeWs]);

  // a request arrived from Findings / the scraper probe plan: create a
  // prefilled tab and open it
  useEffect(() => {
    if (!props.seed || seededRef.current) return;
    seededRef.current = true;
    const hdrObj = Object.fromEntries(props.seed.headers);
    api.createRepeaterTab({
      workspace_id: props.activeWs, name: props.seed.name || hostOf(props.seed.url),
      method: props.seed.method, url: props.seed.url,
      headers: JSON.stringify(hdrObj), body: props.seed.body ?? "",
    }).then(async (t) => {
      await loadTabs(t.id);
      setRaw(rawFromTab(t), t.id);
      props.onSeedConsumed();
      showToast("sent to repeater");
    }).catch((e) => showToast(String((e as Error).message || e)));
  }, [props.seed]);

  // load the active tab's draft when it changes
  useEffect(() => {
    const t = tabs.find((x) => x.id === activeID);
    if (t && drafts[t.id] === undefined) setRaw(rawFromTab(t), t.id);
  }, [activeID]); // eslint-disable-line react-hooks/exhaustive-deps

  const active = tabs.find((t) => t.id === activeID) ?? null;

  // an edit by the operator: keep it and save it to the tab
  const edit = (text: string, t = active) => {
    setRaw(text, t?.id ?? "");
    if (t) saveSoon(t, text);
  };

  const newTab = async () => {
    const t = await api.createRepeaterTab({ workspace_id: props.activeWs, name: `Tab ${tabs.length + 1}` }).catch((e) => {
      showToast(String((e as Error).message || e));
      return null;
    });
    if (t) {
      await loadTabs(t.id);
      // seed an absolute-URL example: the Send parser resolves relative
      // paths against the tab's stored URL, which starts empty
      edit("GET http://example.com/ HTTP/1.1\n\n", t);
    }
  };

  const closeTab = async (id: string) => {
    const name = tabs.find((t) => t.id === id)?.name ?? "this tab";
    if (!(await confirmDelete(`Close "${name}"?`, "Its request and history are deleted. This cannot be undone.", "Close tab"))) return;
    try { await api.deleteRepeaterTab(id); } catch (e) { showToast(String((e as Error).message || e), "err"); return; }
    const rest = tabs.filter((t) => t.id !== id);
    setTabs(rest);
    if (activeID === id) {
      setActiveID(rest[0]?.id ?? "");
      setResp(null);
    }
  };

  const send = async () => {
    setSending(true);
    setErr("");
    try {
      const p = parseRaw(raw, active?.url || "");
      const r = await api.repeaterSend({
        tab_id: activeID || undefined,
        method: p.method, url: p.url, headers: p.headers, body: p.body,
      });
      setResp(r);
      if (activeID) await loadTabs(activeID); // refresh history
    } catch (e) {
      setErr(String((e as Error).message || e));
      setResp(null);
    } finally {
      setSending(false);
    }
  };

  // save-as-template (v3 C11): the operator's captured request becomes a
  // reusable agent seed - the model clones it and mutates one param at a time
  const saveAsTemplate = async () => {
    try {
      const p = parseRaw(raw, active?.url || "");
      await api.saveTemplate({
        workspace_id: props.activeWs, name: active?.name || hostOf(p.url) || "capture",
        method: p.method, url: p.url, headers: p.headers, body: p.body,
      });
      showToast("saved as a template - every scan agent seeds from it", "ok");
    } catch (e) {
      showToast(String((e as Error).message || e));
    }
  };

  const loadFromHistory = (h: RepeaterHistoryEntry) => {
    edit(`${h.method} ${h.url} HTTP/1.1\n` +
      Object.entries(safeObj(h.req_headers)).map(([k, v]) => `${k}: ${v}`).join("\n") +
      (h.req_body ? "\n\n" + h.req_body : "\n"));
    setResp({ status: h.status, duration_ms: h.duration_ms, headers: safeObj(h.resp_headers), body: h.resp_body });
  };

  const respRaw = resp
    ? `HTTP/1.1 ${resp.status}\n` + Object.entries(resp.headers).map(([k, v]) => `${k}: ${v}`).join("\n") + "\n\n" + resp.body
    : "";

  return (
    <div className="rep-page">
      <header className="page-head">
        <div>
          <h2>Repeater</h2>
          <p className="muted small">
            Free-form request workbench for a target you are authorized to test. Send a request,
            inspect the response, then save it as a template to seed the scan agent.
          </p>
        </div>
      </header>
      {/* tab strip (Burp: named sub-tabs + add) */}
      <div className="rep-top">
        <div className="pill-row" style={{ flexWrap: "wrap", gap: 6, alignItems: "center" }}>
          {tabs.map((t) => (
            <span key={t.id} className={`pchip ${t.id === activeID ? "on" : ""}`} onClick={() => setActiveID(t.id)}>
              {t.name || hostOf(t.url) || "tab"}
              <span style={{ marginLeft: 6 }}
                onClick={(e) => { e.stopPropagation(); void closeTab(t.id); }}>×</span>
            </span>
          ))}
          <button className="btn-curl" style={{ padding: "3px 10px", fontSize: 12 }} onClick={() => void newTab()}>
            + New tab
          </button>
        </div>
      </div>

      {tabs.length === 0 ? (
        <div className="panel panel-pad">
          <p className="muted" style={{ margin: 0 }}>
            No tabs. Send a finding here from the Findings screen, or start with <b>+ New tab</b>.
          </p>
        </div>
      ) : (
        <div className="rep-split">
          {/* request */}
          <section className="rep-pane">
            <div className="rep-toolbar">
              <span className="rep-viewtab on">Raw</span>
              <button className="btn-curl" style={{ padding: "4px 10px", fontSize: 11, marginLeft: "auto" }}
                title="save this request as a template - the scan agent seeds from it"
                disabled={!raw.trim()} onClick={() => void saveAsTemplate()}>
                Save as template
              </button>
              <button className="btn-go compact" style={{ padding: "7px 22px" }}
                disabled={sending || !raw.trim()} onClick={() => void send()}>
                {sending ? "sending…" : "Send"}
              </button>
            </div>
            <textarea
              className="rep-raw"
              spellCheck={false}
              value={raw}
              onChange={(e) => edit(e.target.value)}
            />
            {err && <div className="rep-err">✗ {err}</div>}
          </section>

          {/* response */}
          <section className="rep-pane">
            <div className="rep-toolbar">
              <span className="rep-viewtab on">Response</span>
              {resp && (
                <>
                  <span className={`chip ${resp.status > 0 && resp.status < 400 ? "ok" : "err"}`}>{resp.status}</span>
                  <span className="muted small mono">{resp.duration_ms} ms</span>
                  <span className="muted small mono">{fmtLen(resp.body)}</span>
                </>
              )}
              {active?.history && active.history.length > 0 && (
                <button className="btn-curl" style={{ marginLeft: "auto", padding: "2px 10px", fontSize: 11 }}
                  onClick={() => setHistOpen((v) => !v)}>
                  history ({active.history.length}/{HISTORY_CAP})
                </button>
              )}
            </div>
            {resp ? (
              <pre className="rep-raw" style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}>{respRaw}</pre>
            ) : (
              <div className="rep-raw rep-empty">Send the request to see the response.</div>
            )}
            {histOpen && (
              <div className="rep-hist">
                {(active?.history ?? []).map((h) => (
                  <div key={h.id} className="rep-hist-row">
                    <span className={`chip ${h.status > 0 && h.status < 400 ? "ok" : "err"}`}>{h.status || "ERR"}</span>
                    <span className="mono small" style={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {h.method} {h.url}
                    </span>
                    <span className="muted small">{h.duration_ms} ms</span>
                    <button className="btn-curl" style={{ padding: "1px 8px", fontSize: 11, flex: "none" }}
                      onClick={() => loadFromHistory(h)}>load</button>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}

function safeObj(s: string): Record<string, string> {
  try { return JSON.parse(s) as Record<string, string>; } catch { return {}; }
}

function fmtLen(s: string) {
  const n = s?.length ?? 0;
  return n < 1024 ? `${n} B` : `${(n / 1024).toFixed(1)} KB`;
}
