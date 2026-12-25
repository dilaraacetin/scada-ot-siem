import type {
  AnomalyStatus,
  AuditRecord,
  BenchmarkResponse,
  ConduitPolicyRule,
  DeviceRecord,
  IncidentRecord,
  IncidentStatus,
  ModelName,
  ScorePoint,
  SuppressionRule,
  SyslogRecord,
} from "./types";

export const DEFAULT_API_BASE =
  (import.meta.env?.VITE_API_BASE as string | undefined) || "";

export const DEFAULT_API_KEY =
  (import.meta.env?.VITE_API_KEY as string | undefined) || "dev-admin-key-change-me";

export const ANALYST_API_KEY =
  (import.meta.env?.VITE_ANALYST_API_KEY as string | undefined) || "dev-analyst-key-change-me";

export function buildWsUrl(apiBase: string, apiKey: string, loc?: { protocol: string; host: string }): string {
  const encodedKey = encodeURIComponent(apiKey);
  if (apiBase) {
    const base = apiBase.replace(/\/$/, "").replace(/^http/, "ws");
    return `${base}/ws/live?api_key=${encodedKey}`;
  }
  const proto = (loc?.protocol ?? window.location.protocol) === "https:" ? "wss:" : "ws:";
  const host = loc?.host ?? window.location.host;
  return `${proto}//${host}/ws/live?api_key=${encodedKey}`;
}

export function severityBadgeClass(sev: string): string {
  switch (sev.toUpperCase()) {
    case "CRITICAL":
      return "bg-[#EF4444]/15 text-[#FCA5A5] border-[#EF4444]/40";
    case "HIGH":
      return "bg-[#EAB308]/14 text-[#FDE047] border-[#EAB308]/35";
    case "MEDIUM":
      return "bg-white/[0.06] text-[#E4E4E7] border-white/15";
    default:
      return "bg-white/[0.03] text-[#A1A1AA] border-white/10";
  }
}

export class SiemApiClient {
  constructor(
    public baseUrl: string = DEFAULT_API_BASE,
    public apiKey: string = DEFAULT_API_KEY
  ) {}

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "X-API-Key": this.apiKey,
      ...(init.headers as Record<string, string> | undefined),
    };
    const res = await fetch(`${this.baseUrl}${path}`, { ...init, headers });
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try {
        const err = (await res.json()) as { detail?: string };
        if (err.detail) msg = err.detail;
      } catch {
        // ignore JSON parse errors
      }
      throw new Error(msg);
    }
    return (await res.json()) as T;
  }

  getStatus(model?: ModelName): Promise<AnomalyStatus> {
    const q = model ? `?model=${encodeURIComponent(model)}` : "";
    return this.request<AnomalyStatus>(`/api/v1/anomaly/status${q}`);
  }

  getRecentScores(model?: ModelName, limit = 120): Promise<ScorePoint[]> {
    const params = new URLSearchParams({ limit: String(limit) });
    if (model) params.set("model", model);
    return this.request<ScorePoint[]>(`/api/v1/anomaly/recent?${params}`);
  }

  getIncidents(
    status?: string,
    limit = 50
  ): Promise<{ total: number; status_counts?: Record<string, number>; items: IncidentRecord[] }> {
    const params = new URLSearchParams({ limit: String(limit) });
    if (status && status !== "ALL") params.set("status", status);
    return this.request<{ total: number; status_counts?: Record<string, number>; items: IncidentRecord[] }>(
      `/api/v1/incidents?${params}`
    );
  }

  triageIncident(
    id: number,
    status?: IncidentStatus,
    analystNotes?: string,
    suppressMinutes = 0
  ): Promise<IncidentRecord> {
    return this.request<IncidentRecord>(`/api/v1/incidents/${id}`, {
      method: "PATCH",
      body: JSON.stringify({
        status,
        analyst_notes: analystNotes,
        suppress_minutes: suppressMinutes,
      }),
    });
  }

  getSuppressions(): Promise<SuppressionRule[]> {
    return this.request<SuppressionRule[]>("/api/v1/suppressions");
  }

  createSuppression(payload: {
    rule_type: "fp_signature" | "maintenance_zone" | "maintenance_device";
    duration_minutes?: number;
    device_id?: number | null;
    zone?: string | null;
    feature?: string | null;
    attack_type?: string | null;
    reason?: string;
  }): Promise<SuppressionRule> {
    return this.request<SuppressionRule>("/api/v1/suppressions", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  deleteSuppression(id: number): Promise<{ ok: boolean }> {
    return this.request(`/api/v1/suppressions/${id}`, { method: "DELETE" });
  }

  bulkTriageIncidents(
    incidentIds: number[],
    status: IncidentStatus,
    analystNotes?: string,
    options?: { undo?: boolean; restoreMap?: Record<number, IncidentStatus> }
  ): Promise<{ ok: boolean; updated: number; skipped: number; previous_statuses: Record<string, IncidentStatus> }> {
    return this.request("/api/v1/incidents/bulk-triage", {
      method: "POST",
      body: JSON.stringify({
        incident_ids: incidentIds,
        status,
        analyst_notes: analystNotes,
        undo: options?.undo ?? false,
        restore_map: options?.restoreMap ?? undefined,
      }),
    });
  }

  getDevices(): Promise<DeviceRecord[]> {
    return this.request<DeviceRecord[]>("/api/v1/devices");
  }

  getConduitPolicies(): Promise<ConduitPolicyRule[]> {
    return this.request<ConduitPolicyRule[]>("/api/v1/policies/conduits");
  }

  getSyslog(limit = 50): Promise<SyslogRecord[]> {
    return this.request<SyslogRecord[]>(`/api/v1/syslog?limit=${limit}`);
  }

  getBenchmark(model?: ModelName): Promise<BenchmarkResponse> {
    const q = model ? `?model=${encodeURIComponent(model)}` : "";
    return this.request<BenchmarkResponse>(`/api/v1/evaluation/benchmark${q}`);
  }

  getAuditLogs(limit = 40): Promise<AuditRecord[]> {
    return this.request<AuditRecord[]>(`/api/v1/audit?limit=${limit}`);
  }

  updateConfig(payload: {
    active_model?: ModelName;
    project_mode?: "remote" | "lab";
    calibration_mode?: boolean;
    threshold?: number;
    webhook_url?: string;
  }): Promise<{ ok: boolean; updated: string[] }> {
    return this.request("/api/v1/anomaly/config", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  calibrate(payload: {
    model: ModelName;
    pct: number;
    method: "robust_percentile" | "pot";
    apply: boolean;
  }): Promise<{ suggested_threshold: number; count: number; applied: boolean; warning?: string }> {
    return this.request("/api/v1/anomaly/calibrate", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  simulateAttack(payload: {
    attack_type: string;
    severity: number;
    duration: number;
  }): Promise<{ ok: boolean; count: number }> {
    return this.request("/api/v1/anomaly/simulate", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  resetState(includeTelemetry = true): Promise<{ ok: boolean }> {
    return this.request(`/api/v1/anomaly/reset?include_telemetry=${includeTelemetry}`, {
      method: "POST",
    });
  }
}
