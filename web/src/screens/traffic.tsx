import { useCallback, useEffect, useRef, useState } from "react";
import { useKept } from "../hooks/useKept";
import { api, type TrafficBody, type TrafficRecord } from "../api";
import { chooseDelete } from "../components/confirm";
import { Menu, SidePanel, Tabs } from "../components/frame";
import { Select } from "../components/select";
import { showToast, useErrorToast } from "../components/toast";
import { RewriteRules } from "./trafficops";

// Traffic screen: every exchange the engine captured, across tasks. A row
// opens the raw request/response pair. v2 endpoints - PostgreSQL required.

const METHODS = ["", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const LIMIT = 200; // the server's own default page

function statusChip(status: number): string {
  if (status >= 500) return "chip err";
  if (status >= 400) return "chip warn";
  if (status >= 300) return "chip info";
  if (status >= 200) return "chip ok";
  return "chip";
}

export function TrafficScreen() {
  const [tab, setTab] = useKept<"captured" | "rules">("traffic.tab", "captured");
  const [rows, setRows] = useState<TrafficRecord[] | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [method, setMethod] = useKept("traffic.method", "");
  const [q, setQ] = useKept("traffic.q", "");
  const [selected, setSelected] = useState<TrafficBody | null>(null);
  const [err, setErr] = useState("");
  useErrorToast(err);
  const [importing, setImporting] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  const loadSeq = useRef(0);
  const openSeq = useRef(0);

  // Answers can arrive out of order while you type; only the newest counts.
  const load = useCallback(async () => {
    const mine = ++loadSeq.current;
    try {
      const got = await api.traffic({ method, q });
      if (mine === loadSeq.current) { setRows(got); setErr(""); }
    } catch (e) {
      if (mine !== loadSeq.current) return;
      if (String(e).includes("503")) setUnavailable(true);
      else { setRows([]); setErr(String(e)); }
    }
  }, [method, q]);
  useEffect(() => { void load(); }, [load]);

  const open = async (id: string) => {
    const mine = ++openSeq.current;
    try {
      const body = await api.trafficBody(id);
      if (mine === openSeq.current) setSelected(body);
    } catch (e) {
      if (mine === openSeq.current) showToast(`Could not open this exchange: ${String(e)}`, "err");
    }
  };
  const close = () => { openSeq.current++; setSelected(null); };

  const importHAR = async (file: File) => {
    setImporting(true);
    try {
      const res = await api.importHAR("", await file.text());
      showToast(`Imported ${res.imported} exchange${res.imported === 1 ? "" : "s"}${res.skipped ? `, skipped ${res.skipped}` : ""}.`, "ok");
      await api.pruneTraffic().catch(() => undefined); // no-op while retention is off
      await load();
    } catch (e) { showToast(`Import failed: ${String(e)}`, "err"); }
    finally { setImporting(false); }
  };

  const prune = async () => {
    const pick = await chooseDelete(
      "Delete old captured traffic?",
      "Traffic used as evidence for a finding is always kept. This cannot be undone.",
      [
        { value: "30", label: "Older than 30 days" },
        { value: "7", label: "Older than 7 days" },
        { value: "1", label: "Older than 1 day" },
        { value: "0", label: "Everything" },
      ],
    );
    if (pick === null) return;
    try {
      const { removed } = await api.pruneTraffic(Number(pick));
      showToast(removed ? `Deleted ${removed} exchange${removed === 1 ? "" : "s"}.` : "Nothing to delete for that choice.", removed ? "ok" : "info");
      close();
      await load();
    } catch (e) { showToast(`Could not delete traffic: ${String(e)}`, "err"); }
  };

  if (unavailable) {
    return (
      <div className="scr">
        <header className="scr-head"><h2>Traffic</h2></header>
        <div className="card"><p className="none">Traffic capture needs PostgreSQL. Start the console with <span className="mono">ZERQON_DB=postgres</span>; the double-click launcher does this for you.</p></div>
      </div>
    );
  }

  return (
    <div className="scr">
      <header className="scr-head">
        <h2>Traffic</h2>
        <div className="end">
          <Menu about="Traffic" items={[{ label: "Delete old traffic…", danger: true, onPick: () => void prune() }]} />
          <input ref={fileRef} type="file" hidden accept=".har,.json,application/json"
            onChange={(e) => { const f = e.target.files?.[0]; if (f) void importHAR(f); e.target.value = ""; }} />
          <button type="button" className="b main" disabled={importing} onClick={() => fileRef.current?.click()}
            title="Add traffic saved from your own browser (developer tools → Network → export HAR)">Import HAR</button>
        </div>
      </header>

      <div className="scr-filter picks">
        <Tabs label="Traffic views" active={tab} onPick={(k) => { setTab(k); close(); }}
          tabs={[{ key: "captured", label: "Captured" }, { key: "rules", label: "Rewrite rules" }]} />
        {tab === "captured" && (
          <>
            <input type="search" aria-label="Search by URL" placeholder="Search by URL" value={q} onChange={(e) => setQ(e.target.value)} />
            <Select value={method} onChange={setMethod} options={METHODS.map((m) => ({ value: m, label: m || "Any method" }))} />
          </>
        )}
      </div>

      {tab === "rules" ? <RewriteRules /> : (
        <div className="card scr-table">
          <table>
            <thead><tr><th>URL</th><th>Method</th><th>Status</th><th className="num opt">Time taken</th><th className="opt">Captured</th></tr></thead>
            <tbody>
              {(rows ?? []).map((r) => (
                <tr key={r.id} tabIndex={0} className={`clickable${selected?.id === r.id ? " selected" : ""}`}
                  onClick={() => void open(r.id)} onKeyDown={(e) => { if (e.key === "Enter") void open(r.id); }}>
                  <td className="mono wrap-anywhere">{r.url}</td>
                  <td>{r.method}</td>
                  <td><span className={statusChip(r.status)}>{r.status}</span></td>
                  <td className="num opt">{r.duration_ms} ms</td>
                  <td className="opt date">{new Date(r.started_at).toLocaleString([], { dateStyle: "medium", timeStyle: "medium" })}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows === null && <p className="none">Loading…</p>}
          {rows?.length === 0 && (
            <p className="none">{err ? "The traffic could not be loaded." : q || method ? "No exchange matches." : "No traffic captured yet. Run a scan or an autonomous task, or import a HAR file."}</p>
          )}
          {rows && rows.length >= LIMIT && <p className="none">Showing the newest {LIMIT}. Search to find older ones.</p>}
        </div>
      )}

      {selected && (
        <SidePanel title={`${selected.method} ${selected.url}`} onClose={close}
          sub={<>
            <span className={statusChip(selected.status)}>{selected.status}</span> {selected.duration_ms} ms
            {selected.task_id && <> · task <span className="mono">{selected.task_id.slice(0, 8)}</span></>}
            {selected.truncated && <> · cut to 64 KiB per side</>}
          </>}>
          <h4>Request <span className="n">{selected.request_bytes.toLocaleString()} bytes</span></h4>
          <pre>{selected.request || "(empty)"}</pre>
          <h4>Response <span className="n">{selected.response_bytes.toLocaleString()} bytes</span></h4>
          <pre>{selected.response || "(empty)"}</pre>
        </SidePanel>
      )}
    </div>
  );
}
