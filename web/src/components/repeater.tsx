import { useState } from "react";
import { api } from "../api";

// Repeater: edit and re-send a captured request. In-scope only, manual
// budget capped server-side; the response renders beside the original.
export function Repeater(props: {
  scanId: string;
  init: { method: string; url: string; headers: Array<[string, string]>; body?: string };
  onClose: () => void;
}) {
  const [method, setMethod] = useState(props.init.method || "GET");
  const [url, setUrl] = useState(props.init.url);
  const [headersText, setHeadersText] = useState(
    props.init.headers.map(([k, v]) => `${k}: ${v}`).join("\n"),
  );
  const [bodyText, setBodyText] = useState(props.init.body ?? "");
  const [sending, setSending] = useState(false);
  const [resp, setResp] = useState<{ status: number; duration_ms: number; headers: Record<string, string>; body: string } | null>(null);
  const [err, setErr] = useState("");

  const parseHeaders = (): Record<string, string> => {
    const out: Record<string, string> = {};
    for (const line of headersText.split("\n")) {
      const i = line.indexOf(":");
      if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
    }
    return out;
  };

  const send = async () => {
    setSending(true);
    setErr("");
    setResp(null);
    try {
      const r = await api.replay({
        scan_id: props.scanId,
        method,
        url,
        headers: parseHeaders(),
        body: bodyText || "",
      });
      setResp(r);
    } catch (e) {
      setErr(String((e as Error).message || e));
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="modal-back" onClick={props.onClose}>
      <div className="modal panel repeater" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <div className="row1">
            <span className="chip info">repeater</span>
            <span className="muted small">in-scope only · rate-limited · 60/hour budget</span>
          </div>
          <h3>Replay request</h3>
        </div>
        <div className="modal-body">
          <div style={{ display: "flex", gap: 8, marginBottom: 8 }}>
            <select value={method} onChange={(e) => setMethod(e.target.value)} className="mono">
              {["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"].map((m) => <option key={m} value={m}>{m}</option>)}
            </select>
            <input
              type="text" className="mono" style={{ flex: 1, minWidth: 0 }}
              value={url} onChange={(e) => setUrl(e.target.value)}
            />
          </div>
          <textarea
            className="mono rep-editor" rows={4}
            placeholder={"Referer: https://…\nCookie: …"}
            value={headersText} onChange={(e) => setHeadersText(e.target.value)}
          />
          <textarea
            className="mono rep-editor" rows={3}
            placeholder="request body (POST/PUT)"
            value={bodyText} onChange={(e) => setBodyText(e.target.value)}
          />
          <button className="btn-go" style={{ padding: "9px 24px", width: "100%" }} disabled={sending || !url} onClick={() => void send()}>
            {sending ? "sending…" : "Send"}
          </button>
          {err && <div className="auth-result err"><b>✗ failed</b><p className="muted small">{err}</p></div>}
          {resp && (
            <div className="rep-response">
              <div className="row1" style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 6 }}>
                <span className={`chip ${resp.status < 400 ? "ok" : "err"}`}>{resp.status}</span>
                <span className="muted small mono">{resp.duration_ms} ms</span>
              </div>
              <pre className="tabpane mono" style={{ maxHeight: 300, overflowY: "auto" }}>
                {Object.entries(resp.headers).map(([k, v]) => `${k}: ${v}`).join("\n") + "\n\n" + resp.body}
              </pre>
            </div>
          )}
        </div>
        <div className="modal-foot">
          <button className="btn-back" onClick={props.onClose}>Close</button>
        </div>
      </div>
    </div>
  );
}
