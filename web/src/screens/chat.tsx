import { useCallback, useEffect, useRef, useState } from "react";
import { useErrorToast } from "../components/toast";
import { confirmDelete } from "../components/confirm";
import { useKept } from "../hooks/useKept";
import { api, authedURL, type ChatMessage, type ChatSession, type PendingApproval, type ToolCapability } from "../api";
import { CapabilitiesList } from "../components/capabilities";
import { Md } from "../md";

// Chat (gap-closure G4.4): the operator's HITL console against the engine's
// chat agent. Sessions on the left, transcript + composer on the right.
// Tool calls stream in as chips (collapsed, expandable); an ask blocks the
// run and surfaces an inline approval card fed by the G1.1 queue - deciding
// there wakes the blocked call exactly like it does for a worker.

type StreamState =
  | { phase: "idle" }
  | { phase: "streaming" }
  | { phase: "waiting-approval" };

// ChatSeed is what "Ask AI" on a finding hands over: a new session titled
// after the finding, bound to the scan's workspace, with the opening
// question sent automatically.
export type ChatSeed = { title: string; workspaceId: string; message: string };

export function ChatScreen({ seed, onSeedDone }: { seed?: ChatSeed | null; onSeedDone?: () => void }) {
  const [sessions, setSessions] = useState<ChatSession[]>([]);
  const [showArchived, setShowArchived] = useKept("chat.showArchived", false);
  const [activeId, setActiveId] = useKept("chat.activeId", "");
  const [dumpBusy, setDumpBusy] = useState(false);
  const [dumpNote, setDumpNote] = useState("");
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  // A turn is running server-side for this session (possibly started before
  // a navigation): navigating away never stops it - the transcript here
  // refreshes until it lands.
  const [turnRunning, setTurnRunning] = useState(false);
  const [draft, setDraft] = useKept("chat.draft", "");
  // Session credentials (C8, memory-only): the operator's authenticated
  // view for this turn's request tools - the target's 401s are honest
  // without them. React state ONLY, never localStorage, never the store;
  // a reload clears them (the same discipline as the exploiter's drawer).
  const [sessCookie, setSessCookie] = useKept("chat.sessCookie", "");
  const [sessCookieB, setSessCookieB] = useKept("chat.sessCookieB", "");
  const [sessBearer, setSessBearer] = useKept("chat.sessBearer", "");
  const [sessOpen, setSessOpen] = useKept("chat.sessOpen", false);
  const [stream, setStream] = useState<StreamState>({ phase: "idle" });
  const [liveEvents, setLiveEvents] = useState<Array<{ kind: string; text: string }>>([]);
  const [pending, setPending] = useState<PendingApproval[]>([]);
  const [error, setError] = useState("");
  useErrorToast(error);
  const [caps, setCaps] = useState<ToolCapability[] | null>(null);
  const [capsOpen, setCapsOpen] = useState(false);
  // Sessions rail: collapsible so the conversation claims the full width.
  // The choice persists like the workspace key.
  const [railCollapsed, setRailCollapsed] = useState(
    () => localStorage.getItem("zerqon.chat.rail") === "collapsed"
  );
  const toggleRail = () =>
    setRailCollapsed((c) => {
      const next = !c;
      try { localStorage.setItem("zerqon.chat.rail", next ? "collapsed" : "open"); } catch { /* private mode */ }
      return next;
    });
  const abortRef = useRef<AbortController | null>(null);
  const transcriptRef = useRef<HTMLDivElement>(null);

  // The capabilities panel reads the SAME registry a chat turn builds, so
  // what it lists is what the agent can actually call.
  useEffect(() => {
    let alive = true;
    api.chatCapabilities().then((c) => {
      if (alive) setCaps(c.tools ?? []);
    }).catch(() => {
      if (alive) setCaps([]);
    });
    return () => { alive = false; };
  }, []);

  const loadSessions = useCallback(async () => {
    try {
      setSessions(await api.chatSessions(showArchived));
    } catch (e) {
      setError(String(e));
    }
  }, [showArchived]);

  const loadMessages = useCallback(async (id: string) => {
    if (!id) {
      setMessages([]);
      setTurnRunning(false);
      return;
    }
    try {
      const r = await api.chatMessages(id);
      setMessages(r.messages ?? []);
      setTurnRunning(r.running);
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);
  useEffect(() => {
    void loadMessages(activeId);
    setLiveEvents([]);
    setPending([]);
  }, [activeId, loadMessages]);

  // While a turn runs server-side (this one or one started before a
  // navigation), refresh the transcript until the answer lands.
  useEffect(() => {
    if (!turnRunning || !activeId) return;
    const t = setInterval(() => void loadMessages(activeId), 3000);
    return () => clearInterval(t);
  }, [turnRunning, activeId, loadMessages]);

  // "Ask AI" handoff from a finding: create the scoped session, then send
  // the opening question automatically. The ref guards against double-run.
  const seedStarted = useRef(false);
  useEffect(() => {
    if (!seed || seedStarted.current) return;
    seedStarted.current = true;
    (async () => {
      try {
        const s = await api.createChatSession(seed.title, seed.workspaceId);
        await loadSessions();
        setActiveId(s.id);
        onSeedDone?.();
        await send({ body: seed.message, sessionId: s.id });
      } catch (e) {
        setError(String(e));
        onSeedDone?.();
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [seed]);

  // while a run waits on an operator, poll the G1.1 queue for this chat's
  // pending asks (task_id carries the session id)
  useEffect(() => {
    if (stream.phase !== "waiting-approval" || !activeId) return;
    let alive = true;
    const tick = async () => {
      try {
        const rows = await api.approvals("pending");
        if (alive) setPending(rows.filter((r) => !r.task_id || r.task_id === activeId));
      } catch { /* ignore */ }
    };
    void tick();
    const t = setInterval(() => void tick(), 2000);
    return () => { alive = false; clearInterval(t); };
  }, [stream.phase, activeId]);

  useEffect(() => {
    transcriptRef.current?.scrollTo({ top: transcriptRef.current.scrollHeight });
  }, [messages, liveEvents]);

  // Download the discovered entity data as a zip: reads the session's
  // corpus (what the chat found) and triggers a server-side dump.
  const downloadDump = async () => {
    if (!activeId || dumpBusy) return;
    setDumpBusy(true);
    setDumpNote("");
    try {
      const disc = await api.chatDiscovered(activeId);
      const res = await fetch(authedURL("/api/v2/tasks/x/dump-data"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ base_url: disc.origin || "", app_id: disc.app_id || "", entities: disc.entities || [] }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url; a.download = "discovered-data.zip"; a.click();
      URL.revokeObjectURL(url);
      setDumpNote("dump downloaded");
    } catch (e) {
      setDumpNote(String(e).replace(/^\d+: /, ""));
    } finally {
      setDumpBusy(false);
    }
  };

  const decide = async (id: string, approve: boolean) => {
    try {
      await api.decideApproval(id, approve);
      setPending((p) => p.filter((r) => r.id !== id));
    } catch (e) {
      setError(String(e));
    }
  };

  const send = async (override?: { body: string; sessionId: string }) => {
    const body = (override?.body ?? draft).trim();
    const sessionId = override?.sessionId ?? activeId;
    if (!body || !sessionId || stream.phase === "streaming") return;
    if (!override) setDraft("");
    setError("");
    // optimistic user row; the stream refreshes the transcript afterwards
    setMessages((m) => [...m, {
      id: "local-" + Date.now(), session_id: sessionId, role: "user", body, tokens: 0,
    }]);
    setStream({ phase: "streaming" });
    setLiveEvents([]);

    const ac = new AbortController();
    abortRef.current = ac;
    try {
      const res = await fetch(api.chatSendURL(sessionId), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          body,
          // memory-only session credentials: sent per turn, never stored
          session_cookie: sessCookie.trim() || undefined,
          session_cookie_b: sessCookieB.trim() || undefined,
          bearer: sessBearer.trim() || undefined,
        }),
        signal: ac.signal,
      });
      if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`);
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = "";
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        const frames = buf.split("\n\n");
        buf = frames.pop() ?? "";
        for (const frame of frames) {
          const line = frame.split("\n").find((l) => l.startsWith("data: "));
          if (!line) continue;
          let ev: { type?: string; tool?: string; summary?: string; body?: string; pending?: boolean };
          try {
            ev = JSON.parse(line.slice(6));
          } catch {
            continue;
          }
          if (ev.type === "tool_call") {
            setLiveEvents((e) => [...e, {
              kind: ev.pending ? "waiting" : "call",
              text: ev.pending ? `${ev.tool}: ${ev.summary ?? "waiting for an operator decision"}` : `${ev.tool}: ${ev.summary ?? ""}`,
            }]);
            if (ev.pending) setStream({ phase: "waiting-approval" });
          } else if (ev.type === "tool_result") {
            setLiveEvents((e) => [...e, { kind: "result", text: `${ev.tool}: ${ev.body ?? ""}` }]);
            setStream({ phase: "streaming" });
          } else if (ev.type === "answer") {
            const text = (ev.body ?? "").trim();
            // never render a blank assistant bubble - an empty reply is an
            // error event, not an answer
            if (text) setLiveEvents((e) => [...e, { kind: "answer", text }]);
          } else if (ev.type === "error") {
            setLiveEvents((e) => [...e, { kind: "error", text: ev.body ?? "error" }]);
          }
        }
      }
    } catch (e) {
      if (!String(e).includes("abort")) setError(String(e));
    } finally {
      abortRef.current = null;
      setStream({ phase: "idle" });
      setPending([]);
      await loadMessages(override?.sessionId ?? activeId);
      // keep the run's live events visible when it ended badly - a silent
      // empty transcript after a failed run is the worst outcome; they
      // clear on the next send
      setLiveEvents((evs) => (evs.some((e) => e.kind === "error") ? evs : []));
    }
  };

  const cancel = async () => {
    if (!activeId) return;
    try {
      await api.chatCancel(activeId);
    } catch { /* the stream ends on its own */ }
    abortRef.current?.abort();
  };

  const newChat = async () => {
    try {
      // bind to the active workspace: the agent's grounding (recent scans +
      // findings summary) resolves "the site" against it
      const ws = localStorage.getItem("zerqon.workspace") || "";
      const s = await api.createChatSession("New chat", ws);
      await loadSessions();
      setActiveId(s.id);
    } catch (e) {
      setError(String(e));
    }
  };

  const archive = async (s: ChatSession) => {
    try {
      await api.updateChatSession(s.id, { archived: !s.archived });
      await loadSessions();
      if (s.id === activeId) setActiveId("");
    } catch (e) {
      setError(String(e));
    }
  };

  const remove = async (s: ChatSession) => {
    if (!(await confirmDelete(`Delete the chat "${s.title || "Untitled"}"?`, "Its messages are deleted too. This cannot be undone."))) return;
    try {
      await api.deleteChatSession(s.id);
      await loadSessions();
      if (s.id === activeId) setActiveId("");
    } catch (e) {
      setError(String(e));
    }
  };

  // The old page-head ("Chat - Side questions, grounded in…") is gone: the
  // conversation is the screen, and the caps panel below already explains
  // what the AI may do.

  return (
    <div className="chat-page">
      {error && <div className="panel err mono small" style={{ marginBottom: 14 }}>{error}</div>}
      {/* What can the AI do here: the chat tier's real tool registry. */}
      <div className="panel panel-pad" style={{ marginBottom: 12 }}>
        <button
          className="btn-back small"
          style={{ width: "100%", textAlign: "left" }}
          onClick={() => setCapsOpen(!capsOpen)}
        >
          What can the AI do here? {caps ? `(${caps.length} tools)` : ""}
        </button>
        {capsOpen && (
          <div style={{ marginTop: 10 }}>
            {caps === null ? (
              <p className="muted small">loading...</p>
            ) : (
              // The chat page is a fixed-height layout (overflow hidden, the
              // conversation scrolls, the page does not) - an unbounded tool
              // list overflows out of reach. Bound it and scroll inside.
              <div style={{ maxHeight: "45vh", overflowY: "auto", paddingRight: 4 }}>
                <CapabilitiesList tools={caps} />
              </div>
            )}
            <p className="muted small" style={{ marginTop: 8 }}>
              Write and destructive tools never run silently: they surface an approval card here and
              wait for your decision. Heavy tier-3 tools appear only when the heavy worker image is
              selected.
            </p>
          </div>
        )}
      </div>
      {activeId && (
        <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 10 }}>
          <button className="btn-back small" disabled={dumpBusy} onClick={() => void downloadDump()}>
            {dumpBusy ? "Dumping..." : "Download discovered data"}
          </button>
          {dumpNote && <span className="mono small muted">{dumpNote}</span>}
        </div>
      )}
      <div className={`chat-layout${railCollapsed ? " rail-collapsed" : ""}`}>
        {railCollapsed && (
          <button className="btn-secondary small chat-rail-expand" onClick={toggleRail} title="Show sessions panel">
            ⟩ Sessions
          </button>
        )}
        {/* sessions */}
        <div className="panel panel-pad chat-sessions">
          <div style={{ display: "flex", gap: 6, alignItems: "stretch" }}>
            <button className="btn-primary" style={{ flex: 1, minWidth: 0 }} onClick={() => void newChat()}>+ New chat</button>
            <button className="btn-secondary small" title="Hide sessions" aria-label="Hide sessions panel" onClick={toggleRail}>⟨</button>
          </div>
          <label className="small muted" style={{ display: "flex", gap: 6, alignItems: "center", margin: "10px 0 6px" }}>
            <input type="checkbox" checked={showArchived} onChange={(e) => setShowArchived(e.target.checked)} />
            show archived
          </label>
          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            {sessions.length === 0 && <p className="empty-note small">No sessions yet.</p>}
            {sessions.map((s) => (
              <div
                key={s.id}
                className="intel-row"
                style={{ cursor: "pointer", background: s.id === activeId ? "var(--panel-2, rgba(127,127,127,.12))" : undefined }}
                onClick={() => setActiveId(s.id)}
              >
                <div className="intel-main" style={{ minWidth: 0 }}>
                  <span className="intel-value" style={{ display: "block", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{s.title}</span>
                  <span className="mono small muted">{s.created_at ? new Date(s.created_at).toLocaleString() : ""}</span>
                </div>
                <div style={{ display: "flex", gap: 4 }}>
                  <button className="btn-secondary small" title={s.archived ? "unarchive" : "archive"} onClick={(e) => { e.stopPropagation(); void archive(s); }}>
                    {s.archived ? "↩" : "🗄"}
                  </button>
                  <button className="btn-secondary small" title="delete" onClick={(e) => { e.stopPropagation(); void remove(s); }}>✕</button>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* transcript + composer */}
        <div className="panel chat-transcript-panel">
          <div ref={transcriptRef} className="chat-transcript">
            {messages.length === 0 && liveEvents.length === 0 && (
              <div className="chat-empty">
                {activeId
                  ? "Ask anything - the agent answers from this workspace's scans and findings, and can run tools."
                  : "Pick a session on the left, or start a new one - e.g. \u201cwhat did you find on the login page?\u201d"}
              </div>
            )}
            {messages.map((m) => (
              <ChatBubble key={m.id} role={m.role} body={m.body} />
            ))}
            {liveEvents.map((ev, i) => (
              ev.kind === "answer"
                ? <ChatBubble key={"live-" + i} role="assistant" body={ev.text} />
                : (
                  <div key={"live-" + i} className={`chat-chip${ev.kind === "error" ? " chat-chip-err" : ""}`}>
                    {ev.kind === "waiting" ? "⏳ " : ev.kind === "error" ? "✖ " : "🔧 "}{ev.text}
                  </div>
                )
            ))}
            {pending.map((p) => (
              <div key={p.id} className="chat-approval">
                <div className="mono small">🔒 approval needed: <b>{p.tool}</b></div>
                {p.rendered && <div className="mono small muted" style={{ marginTop: 4, wordBreak: "break-all" }}>{p.rendered}</div>}
                {p.reason && <div className="small muted" style={{ marginTop: 4 }}>{p.reason}</div>}
                <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
                  <button className="btn-primary small" onClick={() => void decide(p.id, true)}>Approve</button>
                  <button className="btn-secondary small" onClick={() => void decide(p.id, false)}>Deny</button>
                </div>
              </div>
            ))}
            {turnRunning && stream.phase === "idle" && (
              <div className="chat-chip">
                ⟳ the agent is still working on the previous message - leaving this section doesn't stop
                it; the answer lands here when it finishes
              </div>
            )}
          </div>
          <div className="chat-composer">
            <details className="chat-chip" style={{ marginBottom: 6 }} open={sessOpen} onToggle={(e) => setSessOpen((e.target as HTMLDetailsElement).open)}>
              <summary className="small" style={{ cursor: "pointer" }}>
                Session credentials {sessCookie || sessCookieB || sessBearer ? "· set (memory-only)" : "(optional - for authed targets)"}
              </summary>
              <div style={{ display: "grid", gap: 6, marginTop: 8 }}>
                <input type="password" className="mono" placeholder="Cookie header, e.g. session=abc123; other=..."
                  value={sessCookie} onChange={(e) => setSessCookie(e.target.value)} autoComplete="off" />
                <input type="password" className="mono" placeholder="Second-role Cookie header (A/B checks)"
                  value={sessCookieB} onChange={(e) => setSessCookieB(e.target.value)} autoComplete="off" />
                <input type="password" className="mono" placeholder="Bearer token (Authorization header)"
                  value={sessBearer} onChange={(e) => setSessBearer(e.target.value)} autoComplete="off" />
                <span className="muted small">Rides every http/browser request this session makes. Memory-only: never persisted, cleared on reload.</span>
              </div>
            </details>
            <textarea
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  void send();
                }
              }}
              aria-label="chat composer"
              placeholder={activeId ? "Ask about findings, traces, assets - or tell the agent to run a tool…" : "Create or pick a session first"}
              disabled={!activeId || stream.phase === "streaming"}
              rows={2}
              style={{ flex: 1, resize: "vertical" }}
            />
            {stream.phase === "streaming" || stream.phase === "waiting-approval" ? (
              <button className="btn-secondary" onClick={() => void cancel()}>Stop</button>
            ) : (
              <button className="btn-primary" onClick={() => void send()} disabled={!draft.trim() || !activeId}>Send</button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

function ChatBubble({ role, body }: { role: string; body: string }) {
  if (role === "tool") {
    const [head, ...rest] = body.split("\n");
    return (
      <details className="chat-chip">
        <summary>🔧 {head}</summary>
        <div className="muted" style={{ marginTop: 6, whiteSpace: "pre-wrap", wordBreak: "break-word" }}>{rest.join("\n")}</div>
      </details>
    );
  }
  if (role === "system") {
    return <div className={`chat-bubble system${body.startsWith("error:") ? " error" : ""}`}>{body}</div>;
  }
  // assistant answers carry markdown (bold, lists) - rendered, never raw
  if (role === "assistant") {
    return (
      <div className="chat-bubble assistant">
        <Md text={body} />
      </div>
    );
  }
  return <div className="chat-bubble user">{body}</div>;
}
