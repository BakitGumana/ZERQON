import { useState } from "react";

// What the operator brings to a campaign. The server checks all of it before
// the run starts and refuses with a reason; nothing is stored in the browser.
type LoadedFile = { name: string; text: string };

export type EngagementInputs = {
  scopeFile: LoadedFile | null;
  allowUnsigned: boolean;
  importFile: LoadedFile | null;
  window: string;
  stopAt: string; // datetime-local value, in the browser's timezone
  stopSeverity: string;
  useMemory: boolean;
};

export const noEngagement: EngagementInputs = {
  scopeFile: null, allowUnsigned: false, importFile: null,
  window: "", stopAt: "", stopSeverity: "", useMemory: false,
};

export function engagementBody(v: EngagementInputs) {
  return {
    ...(v.scopeFile ? { scope_file: v.scopeFile.text, allow_unsigned_scope: v.allowUnsigned } : {}),
    ...(v.importFile ? { import_file: v.importFile.text } : {}),
    ...(v.window.trim()
      ? { window: v.window.trim(), window_tz: Intl.DateTimeFormat().resolvedOptions().timeZone }
      : {}),
    ...(v.stopAt ? { stop_at: new Date(v.stopAt).toISOString() } : {}),
    ...(v.stopSeverity ? { stop_on_severity: v.stopSeverity } : {}),
    ...(v.useMemory ? { use_memory: true } : {}),
  };
}

function FileField({ label, hint, accept, file, onFile }: {
  label: string; hint: string; accept: string;
  file: LoadedFile | null; onFile: (f: LoadedFile | null) => void;
}) {
  const [error, setError] = useState("");
  const pick = async (f: File | undefined) => {
    if (!f) return;
    setError("");
    try {
      onFile({ name: f.name, text: await f.text() });
    } catch (e) {
      onFile(null);
      setError(`could not read ${f.name}: ${String(e)}`);
    }
  };
  return (
    <div className="set-card-label">
      <span>{label} <span className="muted">({hint})</span></span>
      {file ? (
        <span>
          <span className="mono small">{file.name}</span>{" "}
          <button type="button" className="btn-back small" aria-label={`Remove ${file.name}`} onClick={() => onFile(null)}>
            Remove
          </button>
        </span>
      ) : (
        <input type="file" aria-label={label} accept={accept} onChange={(e) => void pick(e.target.files?.[0])} />
      )}
      {error && <span className="err small">{error}</span>}
    </div>
  );
}

export function EngagementFields({ value, onChange }: {
  value: EngagementInputs; onChange: (v: EngagementInputs) => void;
}) {
  const set = (patch: Partial<EngagementInputs>) => onChange({ ...value, ...patch });
  const active = Object.keys(engagementBody(value)).filter((k) => k !== "window_tz" && k !== "allow_unsigned_scope").length;
  return (
    <details style={{ marginTop: 10 }}>
      <summary className="small" style={{ cursor: "pointer" }}>
        Scope file, time limits and imports {active > 0 && <span className="chip info">{active} set</span>}
      </summary>
      <div style={{ display: "flex", gap: 12, alignItems: "end", flexWrap: "wrap", marginTop: 8 }}>
        <FileField
          label="Scope file" hint="only its hosts are reachable" accept=".json"
          file={value.scopeFile} onFile={(scopeFile) => set({ scopeFile, allowUnsigned: false })}
        />
        {value.scopeFile && (
          <label className="set-card-label" title="A scope file that was changed after signing is always refused.">
            <span>
              <input
                type="checkbox" checked={value.allowUnsigned} style={{ marginRight: 6 }}
                onChange={(e) => set({ allowUnsigned: e.target.checked })}
              />
              Accept if unsigned
            </span>
          </label>
        )}
        <FileField
          label="Import requests" hint="curl, OpenAPI or HAR" accept=".json,.har,.yaml,.yml,.txt,.sh"
          file={value.importFile} onFile={(importFile) => set({ importFile })}
        />
        <label className="set-card-label" title="No new work starts outside the window; passes already running finish.">
          <span>Work window <span className="muted">(your timezone)</span></span>
          <input value={value.window} onChange={(e) => set({ window: e.target.value })} placeholder="Mon-Fri 22:00-04:00" />
        </label>
        <label className="set-card-label">
          <span>Stop at</span>
          <input type="datetime-local" value={value.stopAt} onChange={(e) => set({ stopAt: e.target.value })} />
        </label>
        <label className="set-card-label">
          <span>Stop on finding</span>
          <select value={value.stopSeverity} onChange={(e) => set({ stopSeverity: e.target.value })}>
            <option value="">never</option>
            <option value="critical">critical</option>
            <option value="high">high or higher</option>
            <option value="medium">medium or higher</option>
            <option value="low">low or higher</option>
            <option value="info">any finding</option>
          </select>
        </label>
        <label className="set-card-label" title="Briefs the planner with confirmed findings from earlier campaigns on this exact host, and saves new ones. Kept on the server's machine and shared by all workspaces.">
          <span>
            <input
              type="checkbox" checked={value.useMemory} style={{ marginRight: 6 }}
              onChange={(e) => set({ useMemory: e.target.checked })}
            />
            Use engagement memory
          </span>
        </label>
      </div>
      <p className="muted small" style={{ marginTop: 6 }}>
        With a scope file, approvals and turbo cannot open other hosts. A session found in the
        import is used only when no session is given above.
      </p>
    </details>
  );
}
