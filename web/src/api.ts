export type Scan = {
  id: string;
  target: string;
  mode: string;
  status: string;
  started_at: string | null;
  finished_at: string | null;
  duration_seconds: number;
  requests: number;
  counts?: Record<string, number>;
};

export type Stats = {
  scan_id: string;
  target: string;
  mode: string;
  status: string;
  assets: number;
  requests: number;
  findings: number;
  counts: Record<string, number>;
  risk_score: number;
};

export type Evidence = {
  kind: string; // request | response | diff | timeline | note
  content: string;
  metadata?: Record<string, string>;
};

export type Finding = {
  id: string;
  scan_id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  verdict: "vulnerable" | "suspected" | "inconclusive" | "filtered";
  confidence: number;
  asset: string;
  module: string;
  description: string;
  remediation: string;
  fingerprint: string;
  cve?: string;
  cwe?: string;
  evidence?: Evidence[];
};

export type Asset = {
  value: string;
  asset_type: string;
  source: string;
  metadata?: Record<string, string>;
};

export type ModuleInfo = {
  name: string;
  category: "recon" | "vuln";
  min_mode: string;
  summary: string;
  checks: string[];
  how: string;
  where: string;
  probes: string[];
  fp_guards: string[];
};

export type ScanEvent = {
  kind: string;
  module: string;
  scan_id: string;
  message: string;
  timestamp: string;
  data?: { requests?: number; finding?: Finding; reason?: string };
};

async function req<T>(url: string, init?: RequestInit): Promise<T> {
  const r = await fetch(url, init);
  if (!r.ok) {
    const body = await r.text();
    throw new Error(`${r.status}: ${body}`);
  }
  return r.json() as Promise<T>;
}

export const api = {
  listScans: () => req<Scan[]>("/api/scans"),
  getScan: (id: string) => req<{ scan: Scan; counts: Record<string, number> }>(`/api/scans/${id}`),
  listFindings: (id: string) => req<Finding[]>(`/api/scans/${id}/findings`),
  listAssets: (id: string) => req<Asset[]>(`/api/scans/${id}/assets`),
  triage: (fingerprint: string, status: string) =>
    req<{ ok: boolean }>("/api/triage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fingerprint, status, note: "" }),
    }),
  startScan: (target: string, mode: string, permission: boolean) =>
    req<{ scan_id: string }>("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, mode, permission }),
    }),
  stats: (scanId?: string) =>
    req<Stats>(scanId ? `/api/stats?scan_id=${scanId}` : "/api/stats"),
  modules: () => req<ModuleInfo[]>("/api/modules"),
  stopScan: (id: string) =>
    req<{ scan_id: string; status: string }>(`/api/scans/${id}/stop`, { method: "POST" }),
};
